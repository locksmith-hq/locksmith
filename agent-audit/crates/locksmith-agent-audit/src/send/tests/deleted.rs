//! Recordings that were deleted or changed.

use super::*;

/// Answers one request, and says whether it had something with it.
pub(super) fn one(listener: &std::net::TcpListener, fake: &mut Fake) -> bool {
    let (mut c, _) = listener.accept().unwrap();
    let mut r = BufReader::new(c.try_clone().unwrap());
    let (mut head, mut size) = (String::new(), 0);
    loop {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        if let Some(n) = l.to_lowercase().strip_prefix("content-length:") {
            size = n.trim().parse().unwrap();
        }
        head += &l;
        if l.trim().is_empty() {
            break;
        }
    }
    // Every server takes the token from either.
    assert!(
        head.contains("\r\nAuthorization: Bearer lsrec_abc"),
        "{head}"
    );
    assert!(
        head.contains("\r\nX-Locksmith-Authorization: Bearer lsrec_abc"),
        "{head}"
    );
    let mut body = vec![0; size];
    r.read_exact(&mut body).unwrap();
    let packed = head.contains("\r\nContent-Encoding: gzip\r\n");
    assert_eq!(packed, body.starts_with(&GZIP), "{head}");
    let hash = agent_audit_core::store::sha256(&body);
    assert!(
        body.is_empty() || head.contains(&format!("x-amz-content-sha256: {hash}")),
        "{head}"
    );
    let path = head.split(' ').nth(1).unwrap();
    let path = path.strip_prefix("/v1/recorder/recordings").unwrap();
    let (code, text) = fake
        .ask(path, (!body.is_empty()).then_some(body.as_slice()))
        .unwrap();
    write!(
        c,
        "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .unwrap();
    if code == 400 && path.ends_with("&parts=true") {
        // It asks again, as the server did not know that.
        return one(listener, fake);
    }
    !body.is_empty()
}

#[test]
fn what_an_agent_did_while_the_plan_had_no_recordings_is_never_sent() {
    let d = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let first = Server::write(d.path(), &url, "lsrec_abc").unwrap();
    let then = format!("{}-x.jsonl", name_now());
    std::fs::write(d.path().join(&then), SENT_IT).unwrap();
    // Another 403 changes nothing.
    assert!(!no_plan(403, "") && !no_plan(500, "plan-feature"));
    std::thread::sleep(Duration::from_millis(1100));
    let sending = start(d.path().into(), false);
    let mut fake = Fake {
        refuse: Some(403),
        said: r#"{"type":"plan-feature"}"#.into(),
        ..Fake::default()
    };
    assert!(!one(&listener, &mut fake), "a line was sent");
    let until = Instant::now() + Duration::from_secs(10);
    let now = loop {
        match Server::read(d.path()) {
            Some(s) if s.since > first.since => break s,
            _ => assert!(Instant::now() < until, "it is still sent"),
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(now.since > then);
    // The next one is asked for, too, and nothing of it is sent before the server takes it.
    let next = format!("{}-x.jsonl", name_now());
    std::fs::write(d.path().join(&next), MAY).unwrap();
    fake.refuse = None;
    assert!(!one(&listener, &mut fake));
    assert!(one(&listener, &mut fake));
    sending.finish();
    assert_eq!(
        fake.kept.into_iter().collect::<Vec<_>>(),
        [(next, MAY.into())]
    );
}

#[test]
fn what_comes_before_a_stopped_line_still_gets_through() {
    let d = tempfile::tempdir().unwrap();
    let before = noise(3_000);
    std::fs::write(d.path().join(NAME), format!("{before}odd\n")).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    f.stops = Some("odd");
    for _ in 0..8 {
        round(&mut s, &mut f).unwrap();
        if let Some(h) = &mut s.far.get_mut(NAME).unwrap().held {
            h.1 = Duration::ZERO;
        }
    }
    // All but less than one small part.
    assert!(before.starts_with(&f.kept[NAME]));
    assert!(before.len() - f.kept[NAME].len() < PART_PLAIN as usize);
    assert_eq!(s.held(), 1);
}

#[test]
fn status_says_that_a_proxy_stops_a_recording() {
    let d = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    Server::write(d.path(), &url, "lsrec_abc").unwrap();
    std::fs::write(d.path().join("9999-x.jsonl"), format!("{MAY}odd\n")).unwrap();
    std::fs::write(d.path().join("9999-y.jsonl"), MAY).unwrap();
    let sending = start(d.path().into(), false);
    let mut fake = Fake {
        stops: Some("odd"),
        ..Fake::default()
    };
    // What it has, and one part of each.
    for _ in 0..3 {
        one(&listener, &mut fake);
    }
    let until = Instant::now() + Duration::from_secs(10);
    let said = loop {
        if let Some(p) = State::read(d.path()).problem {
            break p;
        }
        assert!(Instant::now() < until, "nothing is said");
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(said.starts_with("1 recording is not complete") && said.contains("proxy"));
    assert!(State::read(d.path()).sent.is_some());
    assert_eq!(fake.kept.into_keys().collect::<Vec<_>>(), ["9999-y.jsonl"]);
    // It answers nothing more, so the stop does not wait for it.
    drop(listener);
    sending.finish();
}

#[test]
fn a_deleted_recording_is_told_later_when_a_proxy_stops_that_too() {
    for replaced_too in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        std::fs::write(&path, "a\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        std::fs::remove_file(&path).unwrap();
        if replaced_too {
            std::fs::write(&path, "forged\n").unwrap();
            replaced(&path);
        }
        f.stops = Some("\"gap\"");
        round(&mut s, &mut f).unwrap();
        assert!(!s.far[NAME].over && s.held() == 1 && !s.news("2026-12-25"));
        f.stops = None;
        s.far.get_mut(NAME).unwrap().held = Some((Instant::now(), Duration::ZERO));
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over && s.held() == 0);
        assert_eq!(f.kept[NAME], "a\n");
    }
}

#[test]
fn it_sends_beside_the_recording_with_the_token_and_the_last_lines_at_the_end() {
    let d = tempfile::tempdir().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let name = "9999-x.jsonl";
    let (came, comes) = std::sync::mpsc::channel();
    let serve = std::thread::spawn(move || {
        let mut fake = Fake::default();
        while fake
            .kept
            .get(name)
            .is_none_or(|k| *k != format!("{MAY}b\n"))
        {
            if one(&listener, &mut fake) {
                came.send(fake.kept[name].clone()).unwrap();
            }
        }
    });
    // However slow this computer is, and it does not wait for ever.
    let arrived = || comes.recv_timeout(Duration::from_secs(60)).unwrap();
    assert!(Server::read(d.path()).is_none());
    let server = Server::write(d.path(), &url, "lsrec_abc").unwrap();
    assert_eq!(Server::read(d.path()), Some(server));
    let s = start(d.path().into(), false);
    std::fs::write(d.path().join(name), MAY).unwrap();
    assert_eq!(arrived(), MAY);
    std::fs::write(d.path().join(name), format!("{MAY}b\n")).unwrap();
    s.finish();
    assert_eq!(arrived(), format!("{MAY}b\n"));
    serve.join().unwrap();
    // Nobody answers there any more.
    let s = Server::read(d.path()).unwrap();
    assert!(s.ask("", None).is_err());
}

#[test]
fn a_recording_that_went_away_while_no_recorder_ran_is_told() {
    let d = tempfile::tempdir().unwrap();
    for (at, told) in [
        (OffsetDateTime::now_utc(), true),
        (
            OffsetDateTime::now_utc() - Duration::from_secs(90_000),
            false,
        ),
    ] {
        let mut f = Fake::default();
        f.kept.insert(NAME.into(), "a\nb\n".into());
        f.at = at
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        let mut s = all(d.path().into());
        // Something else to send, or nobody asks.
        std::fs::write(d.path().join("2026-12-25T200000-y-1.jsonl"), "a\n").unwrap();
        round(&mut s, &mut f).unwrap();
        assert_eq!(s.far[NAME].over, told);
    }
}

#[test]
fn a_recording_that_the_recorder_deleted_itself_is_not_told() {
    for restart in [false, true] {
        let d = tempfile::tempdir().unwrap();
        // Names of this test alone: what the server refused is kept for the whole process.
        let (mine, other) = ("2026-12-25T1-mine-1.jsonl", "2026-12-25T1-other-1.jsonl");
        let (ours, theirs) = (d.path().join(mine), d.path().join(other));
        for path in [&ours, &theirs] {
            std::fs::write(path, "a\n").unwrap();
        }
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        f.at = OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        deleting(&ours).unwrap();
        std::fs::remove_file(&ours).unwrap();
        if restart {
            names(&OURS).remove(&ours);
            s = all(d.path().into());
        } else {
            assert!(!s.news("2026-12-25"));
        }
        // One that somebody else deleted is still told.
        std::fs::remove_file(&theirs).unwrap();
        assert!(restart || s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(!s.far[mine].over && !no_more(mine), "{restart}");
        assert!(s.far[other].over && no_more(other), "{restart}");
        assert!(!s.news("2026-12-25"));
    }
}

#[test]
fn what_this_recorder_deleted_is_not_told_when_the_disk_is_full() {
    let d = tempfile::tempdir().unwrap();
    let (path, name) = (
        d.path().join("2026-12-25T1-full-1.jsonl"),
        "2026-12-25T1-full-1.jsonl",
    );
    std::fs::write(&path, "a\n").unwrap();
    // Nothing can be written there.
    std::fs::create_dir(d.path().join(DELETED)).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert!(deleting(&path).is_err());
    std::fs::remove_file(&path).unwrap();
    assert!(!s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    assert!(!s.far[name].over && !no_more(name));
}

#[test]
fn the_note_of_what_was_deleted_forgets_the_old_ones_when_it_is_long() {
    let d = tempfile::tempdir().unwrap();
    let now = crate::hook::now() / 1_000_000_000;
    let (old, new) = (now - 200_000, now - 100_000);
    let before = format!("{old} old.jsonl\n").repeat(4000) + &format!("broken\n{new} new.jsonl\n");
    std::fs::write(d.path().join(DELETED), before).unwrap();
    // The new settings, on their way to their place.
    std::fs::write(d.path().join("server.new"), "x").unwrap();
    deleting(&d.path().join(NAME)).unwrap();
    assert!(d.path().join("server.new").exists());
    let text = std::fs::read_to_string(d.path().join(DELETED)).unwrap();
    let left: Vec<_> = text
        .lines()
        .filter_map(|l| Some(l.split_once(' ')?.1))
        .collect();
    assert_eq!(left, ["new.jsonl", NAME]);
}

#[test]
fn a_recording_waits_until_the_server_has_all_of_it() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    std::fs::write(&path, "a\n").unwrap();
    let server = Server {
        url: "https://a.test".into(),
        since: "2026-12-25".into(),
        file: d.path().join(FILE),
    };
    let is = |server, path: &Path, size| copy(server, path, size);
    assert_eq!(is(Some(&server), &path, 2), Copy::Waits);
    // From before this computer was connected, or never connected.
    let before = d.path().join("2026-12-24.jsonl");
    assert_eq!(is(Some(&server), &before, 2), Copy::None);
    assert_eq!(is(None, &path, 2), Copy::None);
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    assert!(!knows(d.path()));
    round(&mut s, &mut f).unwrap();
    assert!(knows(d.path()));
    assert_eq!(is(Some(&server), &path, 2), Copy::There);
    // It went on.
    assert_eq!(is(Some(&server), &path, 4), Copy::Waits);
    // Nothing of one that stays here is still to come.
    let stays = "2026-12-25T100001-x-1.jsonl";
    std::fs::write(d.path().join(stays), READ).unwrap();
    s.matters = left_in;
    round(&mut s, &mut f).unwrap();
    let size = READ.len() as u64;
    let of = |size| is(Some(&server), &d.path().join(stays), size);
    assert_eq!((of(size), of(size + 1)), (Copy::None, Copy::Waits));
}

#[test]
fn a_change_is_not_forgotten_when_the_server_is_further_than_we_thought() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    std::fs::write(&path, "a\nb\n").unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    // The last part arrived, and its answer did not.
    s.far.get_mut(NAME).unwrap().lines = 1;
    replaced(&path);
    round(&mut s, &mut f).unwrap();
    assert!(s.far[NAME].over && s.far[NAME].lines == 2);
    assert!(s.touched("2026-12-25").is_empty());
}
