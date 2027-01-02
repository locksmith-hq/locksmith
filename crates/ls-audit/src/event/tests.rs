use super::*;
use crate::{GENESIS, verify};

const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_00000000000a);
const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);
const SECRET: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b2);

fn event() -> Event {
    Event {
        kind: kind::RELAY_ATTEMPT,
        actor: Actor::Agent(AGENT),
        target: Some(Target::Secret(SECRET)),
        outcome: outcome::PENDING,
        attrs: Attrs::new()
            .host(Code::new("host"), Host::parse("API.Example.com").unwrap())
            .int(Code::new("status"), 200)
            .code(Code::new("method"), Code::new("get"))
            .id(Code::new("grant_id"), SECRET),
    }
}

#[test]
fn codes_are_checked() {
    assert!(Code::try_new("relay.attempt").is_ok());
    for bad in [
        "",
        "Ok",
        "1x",
        "a b",
        "a-b",
        "x?y=1",
        &*"a".repeat(65).leak(),
    ] {
        assert_eq!(Code::try_new(bad), Err(InvalidIdentifier), "{bad}");
    }
}

#[test]
fn hosts_are_checked() {
    assert_eq!(
        Host::parse("API.example.COM").unwrap().as_str(),
        "api.example.com"
    );
    assert!(Host::parse("10.0.0.1").is_ok());
    assert!(Host::parse("[::1]").is_ok());
    for bad in [
        "",
        "api.example.com:443",
        "api.example.com/v1",
        "a..b",
        "-a.com",
        "x?token=1",
        "user@host",
        "[nope]",
        "sk_live_abc def",
    ] {
        assert_eq!(Host::parse(bad), Err(InvalidIdentifier), "{bad}");
    }
}

#[test]
fn actor_and_target_text() {
    assert_eq!(
        Actor::Agent(AGENT).to_text(),
        "agent:0197c1f0-0000-7000-8000-0000000000a1"
    );
    assert_eq!(
        Actor::Service(Code::new("gateway")).to_text(),
        "service:gateway"
    );
    assert_eq!(
        Target::Grant(SECRET).to_text(),
        "grant:0197c1f0-0000-7000-8000-0000000000b2"
    );
}

#[test]
fn attrs_json_round_trips() {
    let s = event().attrs.stored();
    let j = s.to_json();
    assert_eq!(
        j.to_string(),
        r#"{"grant_id":{"id":"0197c1f0-0000-7000-8000-0000000000b2"},"host":{"host":"api.example.com"},"method":{"code":"get"},"status":{"int":200}}"#
    );
    assert_eq!(StoredAttrs::from_json(&j), Some(s));
    for bad in [
        r#"[]"#,
        r#"{"a":"x"}"#,
        r#"{"a":{"bogus":"x"}}"#,
        r#"{"a":{"int":1.5}}"#,
        r#"{"a":{"id":"x","int":1}}"#,
    ] {
        let v: serde_json::Value = serde_json::from_str(bad).unwrap();
        assert_eq!(StoredAttrs::from_json(&v), None, "{bad}");
    }
}

/// Every constant in a registry module's source is on its `ALL` list (a new constant that
/// is not listed would be refused by the core service).
#[test]
fn registries_list_every_constant() {
    let src = include_str!("../event.rs");
    let inline = |name: &str| {
        let body = &src[src.find(&format!("pub mod {name} {{")).unwrap()..];
        &body[..body.find("\n}\n").unwrap()]
    };
    for (name, body, all) in [
        ("kind", include_str!("kind.rs"), kind::ALL),
        ("outcome", inline("outcome"), outcome::ALL),
        ("attr", include_str!("attr.rs"), attr::ALL),
        ("service", inline("service"), service::ALL),
    ] {
        let mut declared: Vec<&str> = body
            .lines()
            .filter(|l| l.trim_start().starts_with("pub const ") && !l.contains("const ALL:"))
            .map(|l| {
                l.split("Code::new(\"")
                    .nth(1)
                    .unwrap()
                    .split('"')
                    .next()
                    .unwrap()
            })
            .collect();
        let mut listed: Vec<&str> = all.iter().map(|c| c.as_str()).collect();
        declared.sort_unstable();
        listed.sort_unstable();
        assert_eq!(declared, listed, "{name}::ALL out of date");
    }
}

#[test]
fn lookup_accepts_only_listed_codes() {
    assert_eq!(kind::lookup("agent.created"), Some(kind::AGENT_CREATED));
    assert_eq!(outcome::lookup("ok"), Some(outcome::OK));
    assert_eq!(attr::lookup("agent_id"), Some(attr::AGENT_ID));
    assert_eq!(service::lookup("gateway"), Some(service::GATEWAY));
    for bad in [
        "",
        "unknown.kind",
        "AGENT.CREATED",
        "agent.created ",
        "ok;drop",
    ] {
        assert_eq!(kind::lookup(bad), None, "{bad:?}");
    }
    assert_eq!(service::lookup("agent.created"), None);
}

#[test]
fn text_is_bounded_printable_ascii() {
    assert_eq!(
        Text::parse("repository=acme/api ref=refs/heads/main")
            .unwrap()
            .as_str(),
        "repository=acme/api ref=refs/heads/main"
    );
    assert!(Text::parse(&"a".repeat(Text::MAX_LEN)).is_ok());
    for bad in [
        "",
        "a\nb",
        "a\tb",
        "a\u{7f}b",
        "caf\u{e9}",
        "a\0b",
        &"a".repeat(Text::MAX_LEN + 1),
    ] {
        assert_eq!(Text::parse(bad), Err(InvalidIdentifier), "{bad:?}");
    }
}

#[test]
fn text_attr_round_trips_and_is_hashed() {
    let text = Text::parse("repository=acme/api").unwrap();
    let mut e = event();
    e.attrs = e.attrs.text(attr::CLAIMS, text);
    let stored = e.attrs.stored();
    let j = stored.to_json();
    assert_eq!(
        j["claims"],
        serde_json::json!({"text": "repository=acme/api"})
    );
    assert_eq!(StoredAttrs::from_json(&j), Some(stored));
    let r = Record::new(ORG, 1, Uuid::nil(), 1, &e, GENESIS);
    let mut t = r.clone();
    t.attrs = Some(
        event()
            .attrs
            .text(attr::CLAIMS, Text::parse("repository=acme/web").unwrap())
            .stored(),
    );
    assert_ne!(t.compute_hash(), r.hash);
    assert!(verify([r.link()], &[]).ok());
}

/// Pins the record encoding: a change to the field order or layout breaks every stored
/// chain, so it must show up here.
#[test]
fn record_hash_golden_vector() {
    let id = Uuid::from_u128(0x0197c1f0_0000_7000_8000_000000000001);
    let r = Record::new(ORG, 1, id, 1_763_400_000_000_000, &event(), GENESIS);
    let hex: String = r.hash.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, GOLDEN);
    assert_eq!(r.link().stored_hash, Some(r.link().hash));
}
/// Cross-checked against an independent Python implementation of the encoding.
const GOLDEN: &str = "ca9a902281bf312cc2706305a70aa9decb37c479dd1dc2f8548241b8922f9f28";

#[test]
fn every_column_is_covered_by_the_hash() {
    let r = Record::new(ORG, 1, Uuid::nil(), 1, &event(), GENESIS);
    let edits: Vec<fn(&mut Record)> = vec![
        |r| r.org_id = Uuid::max(),
        |r| r.seq = 2,
        |r| r.id = Uuid::max(),
        |r| r.at_micros += 1,
        |r| r.kind.push('x'),
        |r| r.actor.push('x'),
        |r| r.target = None,
        |r| r.outcome = "ok".into(),
        |r| r.attrs = None,
        |r| r.attrs = Some(StoredAttrs::default()),
        |r| r.prev_hash = [1; 32],
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut t = r.clone();
        edit(&mut t);
        assert_ne!(t.compute_hash(), r.hash, "edit {i} not covered");
        assert!(!verify([t.link()], &[]).ok(), "edit {i} verifies");
    }
    assert!(verify([r.link()], &[]).ok());
}
