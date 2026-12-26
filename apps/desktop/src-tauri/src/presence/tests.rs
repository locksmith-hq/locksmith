use super::*;
use crate::session::tests::Server;
use serde_json::{Value, json};
use std::cell::RefCell;

const LIST: &str = "/v1/agent-approvals";
const APPROVE: &str = "/v1/agent-approvals/apv_1/approve";

/// The user, who answers `says` and remembers what they were asked.
struct User {
    says: Result<()>,
    asked: RefCell<Vec<String>>,
}

fn user(says: Result<()>) -> User {
    User {
        says,
        asked: RefCell::default(),
    }
}

impl Ask for User {
    fn ask(&self, reason: &str) -> Result<()> {
        self.asked.borrow_mut().push(reason.into());
        self.says.clone()
    }
}

fn request(id: &str, change: Value) -> Value {
    let mut a = json!({
        "id": id, "agent_name": "Codex", "secret_name": "PAY_KEY",
        "preview": {"method": "POST", "host": "api.example.com", "path": "/v1/refunds"},
        "can_approve": true, "can_approve_once": true, "can_approve_for_a_while": true,
    });
    a.as_object_mut()
        .unwrap()
        .extend(change.as_object().unwrap().clone());
    a
}

fn listing(server: &Server, items: &[Value]) {
    let page = json!({ "items": items }).to_string();
    server.answer(LIST, &[(200, &page)]);
}

/// Tests share the one question the app may ask at a time.
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static TESTS: Mutex<()> = Mutex::new(());
    TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn approves_after_the_user_confirmed_what_the_server_says() {
    let _alone = alone();
    let server = Server::start();
    listing(&server, &[request("apv_1", json!({}))]);
    for (pass, body, end) in [
        (Pass::Call, r#"{"scope":"call"}"#, "once"),
        (
            Pass::Rule { minutes: 60 },
            r#"{"scope":"rule","minutes":60}"#,
            "and again for 1 hour",
        ),
    ] {
        let u = user(Ok(()));
        let done = approve_with(&server.signed_in(), &u, "apv_1", pass).unwrap();
        assert_eq!(done, Outcome::Approved);
        let want = format!("let “Codex” send POST api.example.com/v1/refunds with PAY_KEY, {end}");
        assert_eq!(*u.asked.borrow(), [want]);
        let sent = server.last(APPROVE);
        assert!(sent.starts_with("POST ") && sent.ends_with(body), "{sent}");
    }
}

#[test]
fn an_approval_that_is_not_the_last_says_how_many_are_left() {
    let _alone = alone();
    let server = Server::start();
    listing(&server, &[request("apv_1", json!({}))]);
    // The server's count, not the one the window had: somebody else may have approved meanwhile.
    for (state, given, want) in [
        ("open", 1, Outcome::Waiting { left: 2 }),
        ("approved", 3, Outcome::Approved),
    ] {
        let body = json!({ "state": state, "approvals_needed": 3, "approvals_given": given });
        server.answer(APPROVE, &[(200, &body.to_string())]);
        let done = approve_with(&server.signed_in(), &user(Ok(())), "apv_1", Pass::Call);
        assert_eq!(done.unwrap(), want);
    }
}

#[test]
fn nothing_is_sent_when_the_user_does_not_confirm() {
    let _alone = alone();
    let server = Server::start();
    listing(&server, &[request("apv_1", json!({}))]);
    let u = user(Err(err(Kind::Denied, "no")));
    let e = approve_with(&server.signed_in(), &u, "apv_1", Pass::Call).unwrap_err();
    assert_eq!(e.kind, Kind::Denied);
    assert_eq!(server.last(APPROVE), "");
}

#[test]
fn the_user_is_not_asked_about_what_cannot_be_approved() {
    let _alone = alone();
    let server = Server::start();
    let hour = Pass::Rule { minutes: 60 };
    for (change, id, pass) in [
        (json!({}), "apv_2", Pass::Call),
        (json!({}), "apv_1/../apv_1", Pass::Call),
        (json!({"can_approve": false}), "apv_1", Pass::Call),
        (json!({"can_approve_once": false}), "apv_1", Pass::Call),
        (json!({"can_approve_for_a_while": false}), "apv_1", hour),
        (json!({}), "apv_1", Pass::Rule { minutes: 14 }),
        (json!({}), "apv_1", Pass::Rule { minutes: 1441 }),
    ] {
        listing(&server, &[request("apv_1", change.clone())]);
        let u = user(Ok(()));
        let e = approve_with(&server.signed_in(), &u, id, pass).unwrap_err();
        assert_eq!(e.kind, Kind::BadRequest, "{change} {id}");
        assert!(u.asked.borrow().is_empty(), "{change} {id}");
    }
    assert_eq!(server.last(APPROVE), "");
}

#[test]
fn a_request_on_a_later_page_is_found() {
    let _alone = alone();
    let server = Server::start();
    let first = json!({"items": [request("apv_9", json!({}))], "next": "a+b/="}).to_string();
    let second = json!({"items": [request("apv_1", json!({}))]}).to_string();
    server.answer(LIST, &[(200, &first), (200, &second)]);
    let u = user(Ok(()));
    approve_with(&server.signed_in(), &u, "apv_1", Pass::Call).unwrap();
    assert!(server.last(LIST).contains("&cursor=a%2Bb%2F%3D "));
}

#[test]
fn says_what_the_server_made_of_it() {
    let _alone = alone();
    let server = Server::start();
    let step_up = r#"{"type":"urn:locksmith:problem:step-up-required"}"#;
    let forbidden = r#"{"type":"urn:locksmith:problem:forbidden"}"#;
    let send = |status, body| {
        listing(&server, &[request("apv_1", json!({}))]);
        server.answer(APPROVE, &[(status, body)]);
        approve_with(&server.signed_in(), &user(Ok(())), "apv_1", Pass::Call)
    };
    assert_eq!(send(403, step_up), Ok(Outcome::CodeNeeded));
    for (status, body, kind) in [
        (403, forbidden, Kind::BadRequest),
        (409, "{}", Kind::BadRequest),
        (401, "{}", Kind::SignedOut),
        (503, "<html>", Kind::Unavailable),
    ] {
        assert_eq!(send(status, body).unwrap_err().kind, kind, "{status}");
    }
    server.answer(LIST, &[(503, "{}")]);
    let e = approve_with(&server.signed_in(), &user(Ok(())), "apv_1", Pass::Call);
    assert_eq!(e.unwrap_err().kind, Kind::Unavailable);
}

#[test]
fn one_question_at_a_time() {
    let _alone = alone();
    let server = Server::start();
    listing(&server, &[request("apv_1", json!({}))]);
    let u = user(Ok(()));
    let asking = ASKING.lock().unwrap();
    let e = approve_with(&server.signed_in(), &u, "apv_1", Pass::Call).unwrap_err();
    assert!(e.message.contains("already asking"));
    assert!(u.asked.borrow().is_empty());
    drop(asking);
}

#[test]
fn a_two_factor_code_is_sent_and_entered() {
    let server = Server::start();
    let (send, verify) = ("/v1/me/sign-in-code/step-up", "/v1/me/sign-in-code/verify");
    let s = server.signed_in();
    // An authenticator app has nothing to send.
    server.answer(send, &[(200, "{}"), (409, "{}"), (429, "{}"), (503, "{}")]);
    assert_eq!(send_code_with(&s), Ok(()));
    assert_eq!(send_code_with(&s), Ok(()));
    assert!(
        send_code_with(&s)
            .unwrap_err()
            .message
            .contains("moment ago")
    );
    assert!(send_code_with(&s).is_err());

    server.answer(verify, &[(200, "{}"), (400, "{}"), (429, "{}")]);
    assert_eq!(enter_code_with(&s, "042917"), Ok(()));
    assert!(server.last(verify).ends_with(r#"{"code":"042917"}"#));
    assert_eq!(enter_code_with(&s, "1").unwrap_err().kind, Kind::BadRequest);
    let e = enter_code_with(&s, "1").unwrap_err();
    assert!(e.message.contains("Too many tries"));
}
