//! `POST /v1/ssh/sign` and `GET /v1/ssh/servers`. Which logins are signed is tested in `ls-ssh`; here: what each
//! refusal answers and records, and that nothing is signed that the ledger did not take.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signer as _, SigningKey};
use ls_ssh::{PrivateKey, PublicKey};

use super::*;
use crate::audit::{EventKind, RelayEvent};
use crate::ssh_sign::SshBinding;

const SESSION: [u8; 32] = [9; 32];
const HOST: &str = "web-1.example.com";

fn strings(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn host_key(seed: u8) -> (SigningKey, PublicKey) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let blob = strings(&[b"ssh-ed25519", key.verifying_key().as_bytes()]);
    (key, PublicKey::from_blob(&blob).unwrap())
}

fn agent_key() -> PrivateKey {
    PrivateKey::from_seed(&Zeroizing::new([3; 32]))
}

fn server() -> SshBinding {
    serde_json::from_value(json!({
        "secret_id": VEND, "host": HOST, "user": "deploy",
        "host_key": host_key(1).1.to_string(), "public_key": agent_key().public().to_string(),
    }))
    .unwrap()
}

/// What `smith` sends for a login as `user` to the server whose key has `seed`.
fn login(user: &str, seed: u8) -> Value {
    let (key, public) = host_key(seed);
    let mut data = strings(&[&SESSION]);
    data.push(50);
    data.extend(strings(&[user.as_bytes(), b"ssh-connection", b"publickey"]));
    data.push(1);
    data.extend(strings(&[b"ssh-ed25519", agent_key().public().blob()]));
    let signature = strings(&[b"ssh-ed25519", &key.sign(&SESSION).to_bytes()]);
    json!({
        "secret_id": VEND, "host_key": B64.encode(public.blob()), "session_id": B64.encode(SESSION),
        "host_signature": B64.encode(signature), "data": B64.encode(data),
    })
}

fn stored() -> Vec<u8> {
    agent_key().to_openssh("", 7).as_bytes().to_vec()
}

fn harness_with(value: &[u8], grants: Vec<Grant>, audit: MemoryAudit) -> Harness {
    let bindings = Bindings {
        ssh_bindings: vec![server()],
        ..no_bindings()
    };
    Harness::start_sealing(value, bindings, grants, audit, |r| r)
}

fn relay_grant() -> Grant {
    grant(VEND, "relay", None)
}

fn limited(databases: &str) -> Grant {
    Grant {
        limits: vec![limits("allow", databases, "allow")],
        ..relay_grant()
    }
}

async fn sign(h: &Harness, body: Value) -> (StatusCode, Value) {
    let (status, text) = h.send("/v1/ssh/sign", Some(&h.token), body).await;
    assert!(!text.contains("PRIVATE KEY"));
    (status, serde_json::from_str(&text).unwrap())
}

fn only(h: &Harness) -> RelayEvent {
    let mut events = h.audit.events();
    assert_eq!(events.len(), 1, "{events:?}");
    events.remove(0)
}

#[tokio::test]
async fn a_login_is_signed_and_recorded_with_the_server_it_is_for() {
    let h = harness_with(&stored(), vec![relay_grant()], MemoryAudit::default());
    let (status, answer) = sign(&h, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let signature = B64.decode(answer["signature"].as_str().unwrap()).unwrap();
    let key = agent_key().public();
    let public: &[u8; 32] = key.blob().last_chunk().unwrap();
    let data = B64
        .decode(login("deploy", 1)["data"].as_str().unwrap())
        .unwrap();
    ed25519_dalek::VerifyingKey::from_bytes(public)
        .unwrap()
        .verify_strict(
            &data,
            &ed25519_dalek::Signature::from_bytes(signature.last_chunk().unwrap()),
        )
        .unwrap();
    let ev = only(&h);
    assert_eq!(ev.kind, EventKind::SshSigned);
    assert_eq!((ev.host.as_deref(), ev.port), (Some(HOST), Some(22)));
    assert_eq!(ev.secret_id, VEND);
}

#[tokio::test]
async fn a_refused_login_decrypts_nothing_and_says_why() {
    let ended = Grant {
        expires_at: Some(OffsetDateTime::now_utc() - time::Duration::seconds(1)),
        ..relay_grant()
    };
    let mut other_session = login("deploy", 1);
    other_session["data"] = B64.encode(b"SSHSIG a file").into();
    for (grants, body, slug, outcome, by) in [
        (
            vec![],
            login("deploy", 1),
            "no_grant",
            Outcome::NoGrant,
            None,
        ),
        (
            vec![ended],
            login("deploy", 1),
            "no_grant",
            Outcome::NoGrant,
            None,
        ),
        (
            vec![grant(VEND, "delegate", None)],
            login("deploy", 1),
            "no_grant",
            Outcome::NoGrant,
            None,
        ),
        (
            vec![limited("deny")],
            login("deploy", 1),
            "limit_denied",
            Outcome::Denied,
            Some("limit_denied"),
        ),
        (
            vec![relay_grant()],
            login("deploy", 2),
            "host_key_mismatch",
            Outcome::Denied,
            Some("host_key_mismatch"),
        ),
        (
            vec![relay_grant()],
            login("root", 1),
            "user_not_allowed",
            Outcome::Denied,
            Some("user_not_allowed"),
        ),
        (
            vec![relay_grant()],
            other_session,
            "not_a_login",
            Outcome::Denied,
            Some("not_a_login"),
        ),
    ] {
        let h = harness_with(&stored(), grants, MemoryAudit::default());
        let (status, answer) = sign(&h, body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
        assert_eq!(answer["error"], slug);
        assert!(!answer["message"].as_str().unwrap().is_empty(), "{slug}");
        assert_eq!(h.fetches(), 0, "{slug}");
        let ev = only(&h);
        assert_eq!(ev.kind, EventKind::SshDenied(outcome), "{slug}");
        assert_eq!(ev.refused_by, by);
        assert_eq!(ev.host.as_deref(), Some(HOST));
    }
}

#[tokio::test]
async fn a_request_that_names_no_server_or_makes_no_sense_is_refused() {
    let h = harness_with(&stored(), vec![relay_grant()], MemoryAudit::default());
    let with = |field: &str, v: Value| {
        let mut body = login("deploy", 1);
        body[field] = v;
        body
    };
    for (body, status, slug) in [
        (
            with("secret_id", json!(NO_VEND)),
            StatusCode::FORBIDDEN,
            "not_bound",
        ),
        (
            with("data", json!("not base64!")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            with("command", json!("id")),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (json!({}), StatusCode::BAD_REQUEST, "invalid_request"),
    ] {
        let (got, answer) = sign(&h, body).await;
        assert_eq!((got, answer["error"].as_str().unwrap()), (status, slug));
    }
    let (status, _) = h.send("/v1/ssh/sign", None, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(h.audit.events().is_empty());
    assert_eq!(h.fetches(), 0);
}

#[tokio::test]
async fn a_login_is_refused_and_recorded_when_the_grants_cannot_be_read() {
    let h = harness_with(&stored(), vec![relay_grant()], MemoryAudit::default());
    h.grants.fail_next.store(2, Ordering::SeqCst);
    let (status, answer) = sign(&h, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_eq!(answer["error"], "grants_unavailable");
    assert_eq!(
        only(&h).kind,
        EventKind::SshDenied(Outcome::GrantsUnavailable)
    );
    assert_eq!(h.fetches(), 0);
}

#[tokio::test]
async fn a_login_waits_for_a_person_when_the_limits_ask() {
    let h = harness_with(&stored(), vec![limited("approve")], MemoryAudit::default());
    h.approvals.answers(Held::Waiting);
    let (status, answer) = sign(&h, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(answer["error"], "approval_required");
    assert_eq!(answer["approval_id"], APPROVAL);
    assert_eq!(h.fetches(), 0);
    assert_eq!(only(&h).refused_by, Some("approval_required"));
    assert_eq!(
        h.approvals.previews(),
        [json!({ "method": "CONNECT", "host": HOST, "path": "/",
                 "action": { "kind": "ssh", "user": "deploy", "port": 22 } })]
    );

    h.approvals.answers(Held::Pass);
    let (status, _) = sign(&h, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::OK);
    let signed = h.audit.events().pop().unwrap();
    assert_eq!(signed.approval_id.as_deref(), Some(APPROVAL));
    // A login that would be refused anyway is not put to anybody.
    sign(&h, login("root", 1)).await;
    assert_eq!(h.approvals.previews().len(), 2);
}

#[tokio::test]
async fn a_key_that_is_not_the_servers_signs_nothing() {
    let other = PrivateKey::from_seed(&Zeroizing::new([4; 32])).to_openssh("", 7);
    for value in [other.as_bytes(), b"a password"] {
        let h = harness_with(value, vec![relay_grant()], MemoryAudit::default());
        let (status, answer) = sign(&h, login("deploy", 1)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(answer["error"], "ssh_key_unusable");
        assert!(!answer.to_string().contains("a password"));
        assert_eq!(only(&h).kind, EventKind::SshDenied(Outcome::InjectFailed));
    }
}

#[tokio::test]
async fn no_signature_leaves_when_the_ledger_did_not_take_it() {
    let audit = MemoryAudit {
        fail: true,
        ..MemoryAudit::default()
    };
    let h = harness_with(&stored(), vec![relay_grant()], audit);
    let (status, answer) = sign(&h, login("deploy", 1)).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer["error"], "audit_failed");
    assert!(answer.get("signature").is_none());
}

#[tokio::test]
async fn an_agent_sees_the_servers_it_may_log_in_to() {
    for (grants, seen) in [
        (vec![relay_grant()], 1),
        (vec![limited("approve")], 1),
        (vec![limited("deny")], 0),
        (vec![], 0),
    ] {
        let h = harness_with(&stored(), grants, MemoryAudit::default());
        let (status, body) = h.get("/v1/ssh/servers").await;
        assert_eq!(status, StatusCode::OK);
        let body: Value = serde_json::from_str(&body).unwrap();
        let servers = body["servers"].as_array().unwrap();
        assert_eq!(servers.len(), seen);
        for s in servers {
            assert_eq!(
                *s,
                json!({ "secret_id": VEND, "name": "AWS_BASE", "host": HOST, "port": 22, "user": "deploy",
                        "host_key": host_key(1).1.to_string(), "public_key": agent_key().public().to_string() })
            );
        }
    }
    let h = harness_with(&stored(), vec![relay_grant()], MemoryAudit::default());
    let (_, grants) = h.get("/v1/grants").await;
    let grants: Value = serde_json::from_str(&grants).unwrap();
    assert_eq!(
        grants["grants"][0]["allowed_origin"],
        format!("ssh://deploy@{HOST}:22")
    );
}

#[test]
fn a_binding_that_could_be_read_as_an_option_is_refused() {
    let doc = |change: fn(&mut Value)| {
        let mut b = json!({
            "secret_id": VEND, "host": HOST, "user": "deploy", "version": 2,
            "host_key": host_key(1).1.to_string(), "public_key": agent_key().public().to_string(),
        });
        change(&mut b);
        let doc = json!({ "org_id": ORG, "ssh_binding": [b] });
        Bindings::from_control_plane(doc.to_string().as_bytes())
    };
    let good = doc(|_| {}).unwrap();
    assert_eq!(good.ssh_for_secret(VEND).unwrap().version, 2);
    assert!(good.binds(VEND));
    let changes: [fn(&mut Value); 7] = [
        |b| b["host"] = "-oProxyCommand=id".into(),
        |b| b["host"] = "".into(),
        |b| b["port"] = 0.into(),
        |b| b["user"] = "a b".into(),
        |b| b["host_key"] = "ssh-ed25519 AAAA".into(),
        |b| b["version"] = 0.into(),
        |b| b["password"] = "x".into(),
    ];
    for change in changes {
        assert!(doc(change).is_err());
    }
    let twice = json!({ "org_id": ORG, "ssh_binding": [
        { "secret_id": VEND, "host": HOST, "user": "a", "host_key": host_key(1).1.to_string(),
          "public_key": agent_key().public().to_string() },
        { "secret_id": VEND, "host": HOST, "user": "b", "host_key": host_key(1).1.to_string(),
          "public_key": agent_key().public().to_string() },
    ] });
    assert!(Bindings::from_control_plane(twice.to_string().as_bytes()).is_err());
}
