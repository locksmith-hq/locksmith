use super::*;
use agent_audit_core::store::Writer;
use agent_audit_core::{Act, Row};

mod deleted;
mod parts;

use deleted::*;

fn row(t: u64) -> Row {
    let act = Act::Read {
        path: format!("/tmp/{t}"),
    };
    Row {
        t,
        pid: 1,
        ppid: 0,
        linked: false,
        act,
    }
}

/// Sends every recording, for the tests of how lines get there.
fn all(folder: PathBuf) -> Sender {
    Sender {
        matters: |_| true,
        ..Sender::new(folder)
    }
}

/// Lines of a recording: `cat .env`, what a `curl` that nobody can read may have sent, and what one did send.
const READ: &str = "{\"t\":1,\"do\":\"secret_read\",\"path\":\"/p/.env\"}\n";
const MAY: &str =
    "{\"t\":2,\"do\":\"may_send\",\"to\":\"192.0.2.1:443\",\"holds\":[\"/p/.env\"]}\n";
const SENT_IT: &str = "{\"t\":2,\"do\":\"content\",\"of\":\"sent\",\"name\":\"a.test (192.0.2.1:443)\",\"bytes\":9,\"holds\":[\"/p/.env\"]}\n";
const END: &str = "{\"t\":3,\"do\":\"summary\"}\n";

/// What a request holds, unpacked.
fn plain(body: &[u8]) -> Vec<u8> {
    if !body.starts_with(&GZIP) {
        return body.to_vec();
    }
    let mut out = vec![];
    flate2::read::GzDecoder::new(body)
        .read_to_end(&mut out)
        .unwrap();
    out
}

fn b_lines(body: &[u8]) -> String {
    let b: serde_json::Value = serde_json::from_slice(&plain(body)).unwrap_or_default();
    b["lines"].as_str().unwrap_or_default().to_owned()
}

/// A server that keeps lines and compares nothing but their number.
#[derive(Default)]
struct Fake {
    kept: BTreeMap<String, String>,
    refuse: Option<u16>,
    /// What it says with that.
    said: String,
    calls: usize,
    /// It is from before a server could unpack.
    old: bool,
    /// How many requests came packed.
    packed: usize,
    cut: Vec<String>,
    /// When the last lines came.
    at: String,
    /// Lines with this do not get past the proxy.
    stops: Option<&'static str>,
    /// It takes parts.
    parts: bool,
}

impl Fake {
    fn ask(&mut self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
        if path.ends_with("&parts=true") && !self.parts && self.refuse.is_none() {
            return Ok((400, String::new()));
        }
        self.calls += 1;
        if let Some(c) = self.refuse {
            return if c == 0 {
                Err("offline".into())
            } else {
                Ok((c, self.said.clone()))
            };
        }
        let count = |s: &String| counted(s);
        let Some(body) = body else {
            let all: Vec<_> = self
                    .kept
                    .iter()
                    .map(|(n, s)| {
                        let head = s.trim_end().rsplit_once("\"chain\":\"").map_or("", |(_, h)| h.trim_end_matches("\"}"));
                        let head = if self.parts { head } else { "" };
                        serde_json::json!({ "name": n, "lines": count(s), "head": head, "ended": s.contains("\"summary\""), "updated_at": self.at })
                    })
                    .collect();
            return Ok((200, serde_json::json!(all).to_string()));
        };
        if let Some(name) = path[1..].strip_suffix("/cut") {
            self.cut.push(name.to_owned());
            return Ok((200, "{}".into()));
        }
        if self.stops.is_some_and(|w| b_lines(body).contains(w)) {
            return Ok((403, "<html>Blocked</html>".into()));
        }
        if body.len() > 100 * 1024 {
            return Ok((413, String::new()));
        }
        if body.starts_with(&GZIP) {
            self.packed += 1;
            if self.old {
                return Ok((400, String::new()));
            }
        }
        let body = &*plain(body);
        if b_lines(body).contains('\0') {
            return Ok((400, String::new()));
        }
        if body.len() > 1 << 20 {
            return Ok((413, String::new()));
        }
        let b: serde_json::Value = serde_json::from_slice(body)?;
        let kept = self.kept.entry(path[1..].to_owned()).or_default();
        if b["after"] != count(kept) {
            return Ok((409, String::new()));
        }
        if b["lines"] == GONE {
            return Ok((422, String::new()));
        }
        *kept += b["lines"].as_str().unwrap();
        Ok((200, serde_json::json!({ "ended": false }).to_string()))
    }
}

const NAME: &str = "2026-12-25T100000-x-1.jsonl";

fn round(s: &mut Sender, f: &mut Fake) -> Result<u64, Fail> {
    s.round("2026-12-25", &mut |p, b| f.ask(p, b))
}

#[test]
fn a_file_full_of_nothing_does_not_keep_the_others_back() {
    let d = tempfile::tempdir().unwrap();
    let other = "2026-12-25T100001-x-1.jsonl";
    std::fs::write(d.path().join(NAME), "a\n").unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    // Cut short, and then written on where the recorder was.
    std::fs::write(d.path().join(NAME), "a\n\0\0\0b\n").unwrap();
    std::fs::write(d.path().join(other), "c\n").unwrap();
    round(&mut s, &mut f).unwrap();
    assert!(s.far[NAME].over && no_more(NAME));
    assert_eq!((&*f.kept[NAME], &*f.kept[other]), ("a\n", "c\n"));
}

#[test]
fn new_lines_are_gathered_and_all_go_after_one_question() {
    let since = "2026-12-25";
    let other = "2026-12-25T100001-x-1.jsonl";
    let d = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| std::fs::write(d.path().join(name), text).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    s.gather = Some(GATHER);
    let asks = std::cell::RefCell::new(Vec::<bool>::new());
    let mut go = |s: &mut Sender| {
        asks.borrow_mut().clear();
        s.round(since, &mut |p, b| {
            asks.borrow_mut().push(b.is_some());
            f.ask(p, b)
        })
        .unwrap();
        (f.kept.clone(), asks.borrow().clone())
    };
    write(NAME, "a\n");
    go(&mut s);
    // The server has all of it, so what comes next waits, also when a round begins for another reason.
    write(NAME, "a\nb\n");
    assert!(!s.news(since));
    assert!(go(&mut s).1.is_empty());
    // One that is new does not wait.
    write(other, "c\n");
    assert!(s.news(since));
    assert_eq!(go(&mut s).0[other], "c\n");
    write(other, "c\nd\n");
    write(NAME, "a\nb\nc\n");
    assert!(!s.news(since));
    // The time of one is over, and the other goes along.
    s.far.get_mut(NAME).unwrap().whole = Instant::now().checked_sub(GATHER);
    assert!(s.news(since));
    let (kept, asked) = go(&mut s);
    assert_eq!((&*kept[NAME], &*kept[other]), ("a\nb\nc\n", "c\nd\n"));
    // The first question is whether the server takes parts by now.
    assert_eq!(asked, [false, false, true, true]);
    // One that grows while it is sent has been sent as far as it was then, so it waits too.
    s.far.get_mut(NAME).unwrap().whole = None;
    write(NAME, "a\nb\nc\nd\n");
    let path = d.path().join(NAME);
    let listed = s.files(since).unwrap()[NAME].0;
    s.round(since, &mut |p, b| {
        if b.is_none() {
            std::fs::write(&path, "a\nb\nc\nd\ne\n")?;
        }
        f.ask(p, b)
    })
    .unwrap();
    assert!(std::fs::metadata(&path).unwrap().len() > listed);
    assert!(!s.news(since));
    // When the recorder stops, nothing waits.
    s.gather = None;
    assert!(s.news(since));
    s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
    assert_eq!(f.kept[NAME], "a\nb\nc\nd\ne\n");
    // Nor does one whose agent has ended.
    s.gather = Some(GATHER);
    let end = r#"{"t":1,"pid":1,"do":"summary","rows":5,"lost":0,"still_running":0,"chain":"x"}"#;
    write(NAME, &format!("a\nb\nc\nd\ne\n{end}\n"));
    assert!(s.news(since));
    s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
    assert!(f.kept[NAME].ends_with(&format!("{end}\n")));
}

#[test]
fn one_that_grows_or_has_half_a_line_does_not_end_the_gathering() {
    let since = "2026-12-25";
    let other = "2026-12-25T100001-x-1.jsonl";
    let d = tempfile::tempdir().unwrap();
    let add = |name: &str, text: &str| {
        let mut o = std::fs::OpenOptions::new();
        let mut f = o.create(true).append(true).open(d.path().join(name))?;
        f.write_all(text.as_bytes())
    };
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    s.gather = Some(GATHER);
    add(NAME, "a\n").unwrap();
    add(other, "b\n").unwrap();
    s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
    // Their time is over. Both grow with each part that is sent, and go once all the same.
    for name in [NAME, other] {
        add(name, "c\n").unwrap();
        s.far.get_mut(name).unwrap().whole = Instant::now().checked_sub(GATHER);
    }
    let mut sent = 0;
    s.round(since, &mut |p, b| {
        if b.is_some() {
            sent += 1;
            if sent < 5 {
                add(NAME, "more\n")?;
                add(other, "more\n")?;
            }
        }
        f.ask(p, b)
    })
    .unwrap();
    assert_eq!(sent, 2);
    s.gather = None;
    s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
    // A line that never gets its end. After it was looked at once, the other waits as before.
    s.gather = Some(GATHER);
    add(other, "half").unwrap();
    s.far.get_mut(other).unwrap().whole = None;
    s.round(since, &mut |p, b| f.ask(p, b)).unwrap();
    add(NAME, "new\n").unwrap();
    assert!(!s.news(since));
}

#[cfg(unix)]
#[test]
fn who_follows_hears_what_the_server_took_and_not_what_it_refused() {
    let d = tempfile::tempdir().unwrap();
    let mut heard = crate::local::hears("only-sent");
    let text = crate::local::tests::recording(d.path(), NAME, "only-sent");
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert_eq!(heard(), crate::local::SENT);
    std::fs::write(d.path().join(NAME), format!("{text}\0\0b\n")).unwrap();
    round(&mut s, &mut f).unwrap();
    assert!(s.far[NAME].over);
    assert_eq!(heard(), "");
}

#[test]
fn a_part_that_a_proxy_stops_does_not_keep_the_others_back() {
    let d = tempfile::tempdir().unwrap();
    let other = "2026-12-25T100001-x-1.jsonl";
    let long = format!("{}\n", "x".repeat(1000)).repeat(200);
    std::fs::write(d.path().join(NAME), &long).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    std::fs::write(d.path().join(NAME), format!("{long}odd\n")).unwrap();
    std::fs::write(d.path().join(other), &long).unwrap();
    f.stops = Some("odd");
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept[other], long);
    assert_eq!(f.kept[NAME], long);
    assert_eq!(s.held(), 1);
    // It waits, and longer each time, while the others go on.
    assert!(!s.news("2026-12-25"));
    std::fs::write(d.path().join(other), format!("{long}more\n")).unwrap();
    assert!(s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    assert!(f.kept[other].ends_with("more\n"));
    let again = |s: &mut Sender| {
        let (_, wait) = s.far[NAME].held.unwrap();
        let ago = Instant::now().checked_sub(wait).unwrap();
        s.far.get_mut(NAME).unwrap().held = Some((ago, wait));
    };
    again(&mut s);
    round(&mut s, &mut f).unwrap();
    assert_eq!(s.far[NAME].held.unwrap().1, EVERY * 2);
    // Once it gets through, the rest follows where it was.
    f.stops = None;
    again(&mut s);
    assert!(s.news("2026-12-25"));
    round(&mut s, &mut f).unwrap();
    assert_eq!(
        (f.kept[NAME].clone(), s.held()),
        (format!("{long}odd\n"), 0)
    );
}

#[test]
fn a_forged_file_is_marked_and_none_of_its_lines_are_sent() {
    for sent in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        let mut w = Writer::create(&path).unwrap();
        w.put(row(1)).unwrap();
        w.flush().unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        if sent {
            round(&mut s, &mut f).unwrap();
        }
        let was = f.kept.get(NAME).cloned().unwrap_or_default();
        // A forger can make lines that follow.
        std::fs::remove_file(&path).unwrap();
        let mut forged = Writer::create(&path).unwrap();
        forged.put(row(1)).unwrap();
        forged.put(row(7)).unwrap();
        forged.flush().unwrap();
        assert!(!w.intact(&path) && forged.intact(&path));
        replaced(&path);
        assert!(s.news("2026-12-25"));
        round(&mut s, &mut f).unwrap();
        assert!(s.far[NAME].over && f.kept[NAME] == was);
        assert!(!s.news("2026-12-25"));
    }
}

#[test]
fn a_long_recording_arrives_whole_in_pieces_the_server_takes() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    let mut w = Writer::create(&path).unwrap();
    for t in 0..40 {
        let args = vec!["\"\\\n".repeat(if t % 9 == 0 { 30_000 } else { 900 })];
        let act = Act::Args { args };
        w.put(Row { act, ..row(t) }).unwrap();
    }
    w.flush().unwrap();
    for old in [true, false] {
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        f.old = old;
        assert_eq!(round(&mut s, &mut f).unwrap(), 40);
        assert_eq!(f.kept[NAME], std::fs::read_to_string(&path).unwrap());
        assert!((f.calls > 3 || !old) && !s.far[NAME].over);
    }
}

#[test]
fn status_can_say_since_when_nothing_arrives() {
    let d = tempfile::tempdir().unwrap();
    assert_eq!(State::read(d.path()), State::default());
    note(d.path(), None);
    let ok = State::read(d.path());
    assert!(ok.sent.is_some() && ok.problem.is_none());
    note(d.path(), Some("offline"));
    let bad = State::read(d.path());
    assert_eq!(
        (bad.sent, bad.problem.as_deref()),
        (ok.sent, Some("offline"))
    );
}

#[test]
fn each_line_is_sent_once_also_after_a_restart_and_after_being_offline() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    let mut w = Writer::create(&path).unwrap();
    std::fs::write(d.path().join("2026-12-24T100000-x-1.jsonl"), "old\n").unwrap();
    std::fs::write(d.path().join("server.conf"), "x\n").unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    assert!(!s.news("2026-12-25"));
    w.put(row(1)).unwrap();
    w.put(row(2)).unwrap();
    w.flush().unwrap();
    assert!(s.news("2026-12-25"));
    assert_eq!(round(&mut s, &mut f).unwrap(), 2);
    assert!(!s.news("2026-12-25"));

    f.refuse = Some(0);
    w.put(row(3)).unwrap();
    w.flush().unwrap();
    assert!(round(&mut s, &mut f).is_err() && s.news("2026-12-25"));
    f.refuse = Some(401);
    let e = round(&mut s, &mut f).unwrap_err().to_string();
    assert!(e.contains("connect it again"), "{e}");
    f.refuse = None;
    // Half a line waits for its other half.
    let mut half = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    half.write_all(b"{\"n\":").unwrap();
    let mut again = all(d.path().into());
    assert_eq!(round(&mut again, &mut f).unwrap(), 1);
    // The first one does not know that, asks, and has nothing to add.
    assert_eq!(round(&mut s, &mut f).unwrap(), 0);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(f.kept[NAME], text.strip_suffix("{\"n\":").unwrap());
    assert_eq!(f.kept.len(), 1);
}

#[test]
fn a_busy_agent_does_not_hold_back_the_others() {
    let d = tempfile::tempdir().unwrap();
    let long = noise(12_000);
    std::fs::write(d.path().join(NAME), &long).unwrap();
    std::fs::write(d.path().join("2026-12-25T100001-x-1.jsonl"), "one\n").unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    let mut order = vec![];
    s.round("2026-12-25", &mut |p, b| {
        order.push(p.to_owned());
        f.ask(p, b)
    })
    .unwrap();
    let early = order[2..4].iter().any(|o| o.contains("100001"));
    assert!(early && order.len() > 5, "{order:?}");
    assert_eq!(f.kept[NAME], long);
}

#[test]
fn a_new_recording_does_not_wait_for_all_that_was_left() {
    let d = tempfile::tempdir().unwrap();
    let long = noise(12_000);
    std::fs::write(d.path().join(NAME), &long).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    s.most = Some(Duration::ZERO);
    round(&mut s, &mut f).unwrap();
    assert!(s.more && f.kept[NAME].len() < long.len());
    // An agent starts now.
    let new = "2026-12-25T100001-x-1.jsonl";
    std::fs::write(d.path().join(new), "one\n").unwrap();
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept[new], "one\n");
    while std::mem::take(&mut s.more) {
        round(&mut s, &mut f).unwrap();
    }
    assert_eq!(f.kept[NAME], long);
}

/// Lines that hardly pack, so that a long recording takes many requests.
fn noise(lines: usize) -> String {
    (0..lines)
        .map(|n| agent_audit_core::store::sha256(n.to_string()) + "\n")
        .collect()
}

#[test]
fn a_long_recording_goes_packed_in_few_requests() {
    let d = tempfile::tempdir().unwrap();
    let text = format!("{}\n", "x".repeat(99)).repeat(30_000);
    std::fs::write(d.path().join(NAME), &text).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    assert_eq!(round(&mut s, &mut f).unwrap(), 30_000);
    assert!(f.kept[NAME] == text);
    // One that asks how far it got, and 3 MB.
    assert!(f.calls <= 5 && f.packed == f.calls - 1, "{}", f.calls);
}

#[test]
fn a_server_that_does_not_unpack_gets_the_same_as_before() {
    let d = tempfile::tempdir().unwrap();
    let text = noise(6_000);
    std::fs::write(d.path().join(NAME), &text).unwrap();
    let mut f = Fake {
        old: true,
        ..Fake::default()
    };
    let mut s = all(d.path().into());
    assert_eq!(round(&mut s, &mut f).unwrap(), 6_000);
    assert!(f.kept[NAME] == text && !s.far[NAME].over);
    // It is asked once, and again on the next day: it may be a newer one.
    assert_eq!(f.packed, 1);
    f.old = false;
    s.asked = false;
    std::fs::write(d.path().join(NAME), text.clone() + "z\n").unwrap();
    round(&mut s, &mut f).unwrap();
    assert_eq!((f.packed, s.packs), (2, Some(true)));
    // The server is put back to the older one.
    f.old = true;
    std::fs::write(d.path().join(NAME), text.clone() + "z\ny\n").unwrap();
    round(&mut s, &mut f).unwrap();
    assert!(f.kept[NAME] == text + "z\ny\n" && !s.far[NAME].over);
}

#[test]
fn a_request_holds_whole_lines_and_no_more_than_the_server_takes() {
    let long = "\"".repeat(150_000) + "\n";
    for (text, pack) in [
        (noise(20_000), true),
        (noise(20_000), false),
        ("\"\\\n".repeat(400_000), true),
        ("\u{e9}\n".repeat(100_000), false),
        (long.clone() + "b\n", false),
    ] {
        let (part, body) = request(7, &text, pack).unwrap();
        assert!(text.starts_with(part) && part.ends_with('\n'));
        assert_eq!(b_lines(&body), part);
        if part == long {
            // One line too long is still sent, alone: the server says that it is.
            continue;
        }
        assert!(body.len() <= REQUEST && plain(&body).len() <= UNPACKED);
        assert!(body.len() > REQUEST / 2 || plain(&body).len() > UNPACKED / 2);
    }
}

#[test]
fn a_long_recording_goes_in_parts() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join(NAME);
    let text = noise(12_000) + &"y".repeat(80_000) + "\n";
    std::fs::write(&path, &text).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    assert_eq!(round(&mut s, &mut f).unwrap(), 12_001);
    assert!(f.kept[NAME] == text && f.calls > 3);
}

#[test]
fn a_recording_that_was_cut_or_deleted_is_told_to_the_server_once() {
    for how in ["cut", "gone", "cut before a restart"] {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join(NAME);
        std::fs::write(&path, "a\nb\n").unwrap();
        let (mut s, mut f) = (all(d.path().into()), Fake::default());
        round(&mut s, &mut f).unwrap();
        if how == "gone" {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, "a\n").unwrap();
        }
        if how.ends_with("restart") {
            s = all(d.path().into());
        }
        assert!(s.news("2026-12-25"), "{how}");
        let before = f.calls;
        round(&mut s, &mut f).unwrap();
        assert!(f.calls > before && s.far[NAME].over, "{how}");
        assert!(!s.news("2026-12-25"));
        assert_eq!(f.kept[NAME], "a\nb\n");
    }
}

#[cfg(unix)]
#[test]
fn a_recorder_that_was_stopped_while_the_agent_worked_is_told_to_the_server_once() {
    let d = tempfile::tempdir().unwrap();
    let write = |name: &str| {
        let mut w = Writer::create(&d.path().join(name)).unwrap();
        w.put(row(1)).unwrap();
        w.flush().unwrap();
        w
    };
    let (killed, stopped, whole, running) = (
        "2026-12-25T100000-killed-1.jsonl",
        "2026-12-25T100001-stopped-1.jsonl",
        "2026-12-25T100002-whole-1.jsonl",
        "2026-12-25T100003-running-1.jsonl",
    );
    drop(write(killed));
    write(stopped).finish(2).unwrap();
    write(whole).finish(0).unwrap();
    let _w = write(running);
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    let ago = |s| Some(SystemTime::now() - Duration::from_secs(s));
    // The computer went down after it, or nobody knows.
    s.left("2026-12-25", ago(0).map(|t| t + Duration::from_secs(60)));
    s.left("2026-12-25", None);
    assert!(s.cut.is_empty());
    s.left("2026-12-25", ago(60));
    round(&mut s, &mut f).unwrap();
    // The one before may have been stopped before it could say so.
    assert_eq!(f.cut, [killed, stopped]);
    let mut again = all(d.path().into());
    again.left("2026-12-25", ago(60));
    round(&mut again, &mut f).unwrap();
    assert_eq!(f.cut, [killed, stopped, killed]);
    f.cut = vec![killed.into()];
    s.stopped("2026-12-25");
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.cut, [killed, stopped]);
    assert!(!s.news("2026-12-25"));
}

#[test]
fn what_was_cut_off_is_told_before_the_rest_of_what_waits() {
    let d = tempfile::tempdir().unwrap();
    let cut = "2026-12-25T100001-x-1.jsonl";
    let long = noise(6_000);
    std::fs::write(d.path().join(NAME), &long).unwrap();
    std::fs::write(d.path().join(cut), &long).unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    s.cut.insert(cut.into());
    // There is time for the list, asked for twice, one part of each and one word more.
    let mut calls = 0;
    let r = s.round("2026-12-25", &mut |p, b| {
        calls += 1;
        if calls > 5 {
            return Err("no more time".into());
        }
        f.ask(p, b)
    });
    assert!(r.is_err());
    assert_eq!(f.cut, [cut]);
    // The rest goes on where it was, and the word is said once.
    round(&mut s, &mut f).unwrap();
    assert_eq!(
        (&f.kept[NAME], &f.kept[cut], f.cut.len()),
        (&long, &long, 1)
    );
}

#[test]
fn a_stop_does_not_wait_for_a_server_that_takes_long() {
    let hold = Arc::new(AtomicBool::new(false));
    let held = hold.clone();
    let sending = Sending {
        stop: Arc::default(),
        thread: std::thread::spawn(move || {
            while !held.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }),
        most: Duration::from_millis(50),
    };
    let t = Instant::now();
    sending.finish();
    assert!(t.elapsed() < Duration::from_secs(5));
    hold.store(true, Ordering::Release);
}

#[test]
fn only_a_safe_address_is_taken() {
    for good in [
        "https://api.example.com",
        "https://h:8443/x",
        "http://127.0.0.1:80",
    ] {
        assert!(good_url(good), "{good}");
    }
    for bad in [
        "http://api.example.com",
        "https://a b",
        "https://a\"\nx",
        "file:///etc/passwd",
        "http://127.0.0.1.evil.test",
    ] {
        assert!(!good_url(bad), "{bad}");
    }
    assert!(refused(403, "plan-feature").contains("plan") && refused(500, "").contains("500"));
    assert!(refused(403, "<html>").contains("proxy"));
    let ours = refused(403, r#"{"type":"urn:locksmith:problem:forbidden"}"#);
    assert!(ours.ends_with("answered 403"), "{ours}");
}

#[cfg(unix)]
#[test]
fn odd_things_in_the_folder_do_not_keep_the_others_back() {
    let d = tempfile::tempdir().unwrap();
    let at = |n: &str| d.path().join(n);
    std::fs::create_dir(at("2026-12-25T100000-dir-1.jsonl")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", at("2026-12-25T100000-link-1.jsonl")).unwrap();
    let pipe = std::process::Command::new("mkfifo")
        .arg(at("2026-12-25T100000-pipe-1.jsonl"))
        .status();
    assert!(pipe.unwrap().success());
    for n in [
        "2026-12-25T1 x.jsonl",
        "zzz.jsonl",
        &format!("2026-12-25{}.jsonl", "x".repeat(150)),
    ] {
        std::fs::write(at(n), "x\n").unwrap();
    }
    std::fs::write(at(NAME), "a\n").unwrap();
    let (mut s, mut f) = (all(d.path().into()), Fake::default());
    round(&mut s, &mut f).unwrap();
    assert_eq!(f.kept.keys().collect::<Vec<_>>(), [NAME]);
    assert!(!s.news("2026-12-25"));
}
