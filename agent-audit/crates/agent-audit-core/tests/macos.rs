//! What macOS 15 (Intel) and macOS 26 (Apple) really reported on GitHub's machines, one line per kind of event, and the
//! packets of `curl`. Apple may change its output: record new lines with a new macOS and add them here.
use agent_audit_core::macos::{Packet, Packets, Security};
use agent_audit_core::wire::Wire;

#[test]
fn every_kind_of_event_is_read() {
    let mut s = Security::default();

    let lines = include_str!("macos/events.jsonl");
    let seen: Vec<_> = lines.lines().flat_map(|l| s.line(l)).collect();
    assert_eq!((s.lost, s.unread), (0, 0));
    assert!(seen.iter().all(|x| x.t <= s.upto));
    let names: Vec<_> = seen.iter().map(|x| x.act.name()).collect();
    for want in [
        "start", "program", "args", "end", "read", "create", "delete", "rename", "link", "change",
        "connect", "listen", "signal",
    ] {
        assert!(
            names.iter().any(|n| *n == want),
            "{want} is missing: {names:?}"
        );
    }
    assert!(
        seen.iter()
            .all(|x| x.t > 1_798_000_000_000_000_000 && x.pid > 0)
    );
}

#[test]
fn connections_have_their_names_and_the_words_of_a_web_request() {
    let (mut p, mut w) = (Packets::default(), Wire::default());
    let mut asked = vec![];
    for l in include_str!("macos/net.txt").lines() {
        if let Some(Packet::Data(d)) = p.line(l) {
            asked.extend(w.take(d));
        }
    }
    asked.dedup();
    assert_eq!(
        asked,
        [
            "example.com",
            "www.example.org",
            "example.com",
            "www.example.org"
        ]
    );
    let told = w.told(u64::MAX, None);
    let names: Vec<_> = told.iter().map(|t| (t.host.as_str(), t.sealed)).collect();
    let once = [
        ("example.com", true),
        ("example.com", false),
        ("www.example.org", true),
    ];
    assert_eq!(names, [once, once].concat());
    let plain = String::from_utf8_lossy(&told[1].data);
    assert!(plain.starts_with("POST /act34 HTTP/1.1") && plain.ends_with("act34 plain words"));
    assert!(matches!(told[0].to.rsplit_once(':'), Some((_, "443"))));
}
