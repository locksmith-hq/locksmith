//! macOS and Windows report the whole computer, from more than one source at once. This puts the events in the order
//! they happened, keeps those of agents, and writes them down.
use crate::Fail;
use crate::hook::now;
use crate::record::{Found, Origin, Sink, What};
use agent_audit_core::Act;
use agent_audit_core::agents::Agents;
use agent_audit_core::follow::{Follow, Missing, Out};
use agent_audit_core::wire::Piece;
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

/// What a source says.
pub enum News {
    /// Time, process, its parent (0 when not known), and what it did.
    Did(u64, u32, u32, Act),
    /// Time, and a program that was there before the source began. An agent's was asked for more.
    Runs(u64, Running, Found),
    /// The first packet of a connection, or an answer to a name lookup.
    #[cfg_attr(
        all(windows, not(test)),
        expect(dead_code, reason = "macOS shows packets")
    )]
    Data(Piece),
    /// A name a program looked up, and its address.
    #[cfg_attr(
        all(target_os = "macos", not(test)),
        expect(dead_code, reason = "Windows says both")
    )]
    Name(String, IpAddr),
    /// Time, process, and where and by whom it was started.
    Began(u64, u32, Origin),
    /// The source that tells its events in order is this far.
    #[cfg_attr(
        all(windows, not(test)),
        expect(dead_code, reason = "Windows has no such source")
    )]
    Upto(u64),
    /// This many events were lost.
    Lost(u64),
    /// The source ended, so the recording would go on with a hole.
    Broken(String),
}

pub struct Running {
    pub pid: u32,
    /// 0 when it is gone. Its number may be another program's by now.
    pub parent: u32,
    pub program: String,
    pub args: Vec<String>,
}

/// Tells of the programs that run already, each after the one that started it. To be asked for when the source has
/// begun, with the time from before they were looked for: what started or ended since then is told by the source.
///
/// On a busy computer they are handled minutes later. An agent can be over by then, so it is asked now.
pub fn already_running(
    t: u64,
    all: Vec<Running>,
    agents: &Agents,
    tell: &Sender<News>,
) -> Result<(), Fail> {
    let mut left: BTreeMap<u32, Vec<Running>> = BTreeMap::new();
    let known: HashSet<u32> = all.iter().map(|r| r.pid).collect();
    let before = |r: &Running| crate::platform::born(r.pid).is_none_or(|b| b <= t);
    for r in all.into_iter().filter(before) {
        // Without a parent it is at the top.
        let up = r.parent != r.pid && known.contains(&r.parent);
        left.entry(if up { r.parent } else { 0 })
            .or_default()
            .push(r);
    }
    let top = left.remove(&0).unwrap_or_default();
    let mut at: Vec<_> = top.into_iter().map(|r| (r, false)).collect();
    while let Some((r, below)) = at.pop() {
        let agents_own = below || agents.of(&r.program, &r.args).is_some();
        let children = left.remove(&r.pid).unwrap_or_default();
        at.extend(children.into_iter().map(|c| (c, agents_own)));
        let mut it = Found::default();
        if agents_own {
            tell.send(News::Began(t, r.pid, Origin::of(r.pid)))?;
            it = Found::of(r.pid);
        }
        tell.send(News::Runs(t, r, it))?;
    }
    Ok(())
}

/// What waits for the events of the other sources.
enum Told {
    Did(u32, u32, Act),
    Runs(Running, Found),
}

impl Told {
    fn pid(&self) -> u32 {
        match self {
            Self::Did(pid, ..) => *pid,
            Self::Runs(r, _) => r.pid,
        }
    }
}

/// What the platform knows better.
pub struct Platform {
    /// How long an event may come after a later one of another source.
    pub late: Duration,
    /// Does something that is told, so that also on a quiet computer it shows how far a source is that tells its events in
    /// order. `None` when there is no such source.
    pub mark: Option<fn()>,
    pub exists: fn(u32) -> bool,
    pub stop: Box<dyn Fn() -> bool>,
    /// The whole path of the program that started with this id at this time, when an event only had its short name.
    pub program: Box<dyn Fn(u64, u32) -> Option<String>>,
}

/// Until when everything is told.
enum Until {
    /// One source tells its events in order, and no other is later than that one: how far it is, and when it said so.
    Told(u64, Instant, fn()),
    Guess(Behind),
}

impl Until {
    fn now(&mut self, late: Duration) -> u64 {
        match self {
            Self::Told(t, at, mark) => {
                if at.elapsed() > Duration::from_secs(1) {
                    mark();
                    *at = Instant::now();
                }
                t.saturating_sub(late.as_nanos() as u64)
            }
            Self::Guess(behind) => now().saturating_sub(behind.wait().as_nanos() as u64),
        }
    }
}

/// How far behind the sources are, where none tells its events in order. A busy computer hands its events over later than usual, and one source later than
/// another, so the time to wait for the others follows the slowest event of the last while.
struct Behind {
    least: Duration,
    worst: Duration,
}

/// An event with a time from long ago does not hold up the others for ever.
const MOST: Duration = Duration::from_secs(600);

impl Behind {
    fn saw(&mut self, t: u64) {
        let by = Duration::from_nanos(now().saturating_sub(t));
        self.worst = self.worst.max(by.min(MOST));
    }

    /// Asked every 100 ms: half of a delay is forgotten in 14 seconds.
    fn wait(&mut self) -> Duration {
        self.worst = self.worst.mul_f64(0.995);
        self.least.max(self.worst.mul_f64(1.5))
    }
}

/// How long `run` waits for programs the agent left behind before it closes the recording.
const LINGER: Duration = Duration::from_secs(2);

pub fn record(
    what: What,
    agents: Agents,
    sink: &mut Sink,
    news: &Receiver<News>,
    p: &Platform,
) -> Result<(), Fail> {
    let mut f = Follow::new(agents, matches!(what, What::Every), std::process::id());
    let one = match what {
        What::One { pid, agent } => {
            put(vec![f.adopt(pid, &agent, now())], sink);
            sink.found(pid, pid, 0, Found::of(pid));
            Some(pid)
        }
        What::Every => None,
    };
    let (mut waiting, mut pieces) = (BTreeMap::new(), Vec::new());
    let (mut n, mut left, mut looked, mut missing) =
        (0u64, None::<Instant>, now(), Missing::default());
    let mut next = Instant::now();
    #[cfg(unix)]
    let mut late = crate::late::Late::default();
    let mut told = p.mark.map_or(
        Until::Guess(Behind {
            least: p.late,
            worst: Duration::ZERO,
        }),
        |mark| Until::Told(0, Instant::now(), mark),
    );
    loop {
        match news.recv_timeout(next.saturating_duration_since(Instant::now())) {
            Ok(News::Did(t, pid, ppid, act)) => {
                n += 1;
                if let Until::Guess(behind) = &mut told {
                    behind.saw(t);
                }
                waiting.insert((t, n), Told::Did(pid, ppid, act));
                if Instant::now() < next {
                    continue;
                }
            }
            Ok(News::Runs(t, r, it)) => {
                n += 1;
                waiting.insert((t, n), Told::Runs(r, it));
            }
            Ok(News::Data(p)) if p.root == 0 && p.received => sink.piece(p),
            Ok(News::Data(p)) => pieces.push(p),
            Ok(News::Name(name, ip)) => sink.learn(&name, ip),
            Ok(News::Began(t, pid, from)) => sink.began(t, pid, from),
            Ok(News::Upto(t)) => {
                if let Until::Told(upto, at, _) = &mut told {
                    (*upto, *at) = ((*upto).max(t), Instant::now());
                    #[cfg(unix)]
                    late.came(Duration::from_nanos(now().saturating_sub(*upto)), *at);
                }
            }
            Ok(News::Lost(lost)) => sink.gap(lost),
            Ok(News::Broken(why)) => return Err(why.into()),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err("the events of the computer stopped".into());
            }
        }
        next = Instant::now() + Duration::from_millis(100);
        #[cfg(unix)]
        if late.keep() {
            crate::local::tell_all(crate::local::LATE);
        }
        #[cfg(unix)]
        if one.is_none() && sink.quits(!f.roots().is_empty(), |pid| f.root_of(pid).is_some()) {
            crate::platform::stop_now();
        }
        let stop = (p.stop)();
        if stop {
            for x in news.try_iter() {
                match x {
                    News::Did(t, pid, ppid, act) => {
                        n += 1;
                        waiting.insert((t, n), Told::Did(pid, ppid, act));
                    }
                    News::Runs(t, r, it) => {
                        n += 1;
                        waiting.insert((t, n), Told::Runs(r, it));
                    }
                    News::Began(t, pid, from) => sink.began(t, pid, from),
                    _ => {}
                }
            }
        }
        let until = if stop { u64::MAX } else { told.now(p.late) };
        let mut sent: Vec<Piece> = pieces.extract_if(.., |p: &mut Piece| p.t < until).collect();
        sent.sort_by_key(|p| p.t);
        let mut sent = sent.into_iter().peekable();
        let piece = |mut p: Piece, f: &Follow, sink: &mut Sink| {
            if let Some(root) = f.root_at(p.pid, p.t) {
                p.root = root;
                sink.piece(p);
            }
        };
        let later = waiting.split_off(&(until, 0));
        for ((t, _), told) in std::mem::replace(&mut waiting, later) {
            // After the start of the program that sent it, and before the rows of the same time, which may be its end.
            while let Some(p) = sent.next_if(|p| p.t <= t) {
                piece(p, &f, sink);
            }
            let (pid, ppid, act) = match told {
                Told::Did(pid, ppid, act) => (pid, ppid, act),
                Told::Runs(r, it) => {
                    put(f.runs(t, r.pid, r.parent, r.program, r.args), sink);
                    if let Some(root) = f.root_of(r.pid) {
                        sink.found(root, r.pid, r.parent, it);
                    }
                    continue;
                }
            };
            let act = match act {
                Act::Program { path } if !path.contains(['/', '\\']) => Act::Program {
                    path: (p.program)(t, pid).unwrap_or(path),
                },
                act => act,
            };
            let ended = matches!(act, Act::End { .. });
            if let Act::Start { child } = act {
                missing.started(child);
            }
            sink.handled = t;
            put(f.see(t, pid, ppid, act), sink);
            if ended {
                sink.ended(t, pid);
            }
        }
        for p in sent {
            piece(p, &f, sink);
        }
        sink.handled = until.min(now());
        #[cfg(target_os = "macos")]
        crate::leave::handled(sink.handled);
        if until > looked && now() > looked + 5_000_000_000 {
            // All is told from before the last look.
            let waits: HashSet<u32> = waiting.values().map(Told::pid).collect();
            let gone: HashSet<u32> = f
                .members()
                .into_iter()
                .filter(|m| !waits.contains(m) && !(p.exists)(*m))
                .collect();
            for g in missing.again(gone) {
                put(f.gone(g), sink);
            }
            looked = now();
        }
        sink.flush()?;
        if let Some(root) = one {
            let running = f.alive(root);
            if running == 0 {
                return Ok(());
            }
            // The agent itself ended and left programs running.
            if f.root_of(root).is_none() && left.get_or_insert_with(Instant::now).elapsed() > LINGER
            {
                println!(
                    "{running} programs the agent started are still running, and are no longer recorded. The always-on service follows them to \
                     their end."
                );
                sink.end(root, u64::from(running));
                return sink.flush();
            }
        }
        if stop {
            for root in f.roots() {
                sink.end(root, u64::from(f.alive(root)));
            }
            return sink.flush();
        }
    }
}

fn put(out: Vec<Out>, sink: &mut Sink) {
    for o in out {
        match o {
            Out::Begin { root, agent, t } => sink.begin(root, &agent, t),
            Out::Row(root, row) => sink.row(root, row),
            Out::End(root) => sink.end(root, 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_audit_core::store::{Check, load};
    use std::sync::mpsc::channel;

    fn platform(stop: fn() -> bool) -> Platform {
        Platform {
            late: Duration::from_millis(500),
            mark: None,
            exists: |_| true,
            stop: Box::new(stop),
            program: Box::new(|_, pid| (pid == 6).then(|| r"C:\x\node.exe".into())),
        }
    }

    #[test]
    fn events_of_two_sources_are_put_in_order_and_the_file_is_closed() {
        let d = tempfile::tempdir().unwrap();
        let (mut s, (tx, rx), t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            channel(),
            now(),
        );
        let did = |after: u64, pid, act| tx.send(News::Did(t + after, pid, 0, act)).unwrap();
        did(3, 6, Act::Create { path: "/a".into() });
        did(1, 5, Act::Start { child: 6 });
        did(
            2,
            99,
            Act::Create {
                path: "/not the agent".into(),
            },
        );
        tx.send(News::Lost(4)).unwrap();
        did(5, 5, Act::End { code: 0, signal: 0 });
        did(4, 6, Act::End { code: 0, signal: 0 });
        record(
            What::One {
                pid: 5,
                agent: "x".into(),
            },
            Agents::new(&[]),
            &mut s,
            &rx,
            &platform(|| false),
        )
        .unwrap();
        let l = load(&s.done[0].0).unwrap();
        let names: Vec<_> = l.rows.iter().map(|r| r.act.name().to_owned()).collect();
        assert_eq!((l.check, l.lost), (Check::Whole, 4));
        assert_eq!(
            names,
            [
                "recording",
                "gap",
                "start",
                "create",
                "end",
                "end",
                "summary"
            ]
        );
    }

    #[test]
    fn an_agent_that_is_over_before_anybody_looked_still_has_its_folder() {
        let d = tempfile::tempdir().unwrap();
        let (mut s, (tx, rx), t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            channel(),
            now(),
        );
        // No program has this number now.
        let pid = 4_000_000_001;
        let began = |after, folder: &str| {
            let from = Origin {
                folder: Some(folder.into()),
                whose: None,
                app: None,
            };
            tx.send(News::Began(t + after, pid, from)).unwrap();
        };
        let did = |after, act| tx.send(News::Did(t + after, pid, 0, act)).unwrap();
        // The second one got the number of the first one.
        for (from, folder) in [(1, "/work/shop"), (10, "/work/other")] {
            let args = vec!["codex".into()];
            began(from, folder);
            did(
                from,
                Act::Program {
                    path: "/x/codex".into(),
                },
            );
            did(from, Act::Args { args });
            did(from + 5, Act::End { code: 0, signal: 0 });
        }
        record(
            What::Every,
            Agents::new(&[]),
            &mut s,
            &rx,
            &platform(|| true),
        )
        .unwrap();
        let folders: Vec<_> = s
            .done
            .iter()
            .map(|f| match &load(&f.0).unwrap().rows[0].act {
                Act::Recording { folder, .. } => folder.clone(),
                a => panic!("{a:?}"),
            })
            .collect();
        assert_eq!(folders, ["/work/shop", "/work/other"]);
    }

    #[test]
    fn programs_that_run_already_are_told_from_the_top_down() {
        let (tx, rx) = channel();
        let one = |pid, parent| Running {
            pid,
            parent,
            program: String::new(),
            args: vec![],
        };
        // 7 was started by one that is gone, and Windows says of its first process that it started itself.
        let all = vec![one(3, 2), one(2, 1), one(1, 1), one(7, 99)];
        already_running(now(), all, &Agents::new(&[]), &tx).unwrap();
        let got: Vec<u32> = rx
            .try_iter()
            .map(|n| match n {
                News::Runs(_, r, _) => r.pid,
                _ => 0,
            })
            .collect();
        assert_eq!(got.len(), 4);
        let at = |pid| got.iter().position(|p| *p == pid).unwrap();
        assert!(at(1) < at(2) && at(2) < at(3));
    }

    #[test]
    fn an_agent_that_runs_already_is_not_ended_by_being_told_of() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Sink::new(d.path().into(), crate::record::Keep::default());
        let ((tx, rx), t) = (channel(), now());
        let runs = |pid, parent| Running {
            pid,
            parent,
            program: "/x/sh".into(),
            args: vec!["sh".into()],
        };
        let all = vec![runs(5, 1), runs(6, 5)];
        already_running(now(), all, &Agents::new(&[]), &tx).unwrap();
        tx.send(News::Did(
            t + 1_000_000_000,
            6,
            5,
            Act::Read { path: "/a".into() },
        ))
        .unwrap();
        for pid in [6, 5] {
            tx.send(News::Did(
                t + 1_100_000_000,
                pid,
                0,
                Act::End { code: 0, signal: 0 },
            ))
            .unwrap();
        }
        let what = What::One {
            pid: 5,
            agent: "x".into(),
        };
        record(what, Agents::new(&[]), &mut s, &rx, &platform(|| false)).unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        let names: Vec<_> = rows.iter().map(|r| r.act.name()).collect();
        assert_eq!(
            names,
            [
                "recording",
                "start",
                "program",
                "args",
                "read",
                "end",
                "end",
                "summary"
            ]
        );
    }

    #[test]
    fn an_agent_that_ran_before_and_is_over_when_its_events_come_is_recorded_all_the_same() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Sink::new(d.path().into(), crate::record::Keep::default());
        let ((tx, rx), t) = (channel(), now());
        let agent = Running {
            pid: 4_000_000_002,
            parent: 0,
            program: "/x/codex".into(),
            args: vec!["codex".into()],
        };
        already_running(t, vec![agent], &Agents::new(&[]), &tx).unwrap();
        let did = |after, act| News::Did(t + after, 4_000_000_002, 0, act);
        tx.send(did(1, Act::Create { path: "/a".into() })).unwrap();
        tx.send(did(2, Act::End { code: 0, signal: 0 })).unwrap();
        let over = Platform {
            exists: |_| false,
            ..platform(|| true)
        };
        record(What::Every, Agents::new(&[]), &mut s, &rx, &over).unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        let names: Vec<_> = rows.iter().map(|r| r.act.name()).collect();
        let all = ["recording", "program", "args", "create", "end", "summary"];
        assert_eq!(names, all);
    }

    #[test]
    fn a_connection_waits_for_the_start_of_its_program_however_late_that_is_told() {
        use std::sync::atomic::{AtomicU32, Ordering};
        static MARKS: AtomicU32 = AtomicU32::new(0);
        let d = tempfile::tempdir().unwrap();
        let mut s = Sink::new(d.path().into(), crate::record::Keep::default());
        let ((tx, rx), t) = (channel(), now() - 60_000_000_000);
        let did = move |tx: &Sender<News>, after, pid, act| {
            tx.send(News::Did(t + after, pid, 0, act)).unwrap();
        };
        let connect = Act::Connect {
            to: "192.0.2.1:80".into(),
            proto: "tcp".into(),
            host: String::new(),
        };
        did(&tx, 3, 6, connect);
        tx.send(News::Upto(t)).unwrap();
        // The other source is far behind, and quiet for a while.
        std::thread::spawn(move || {
            while MARKS.load(Ordering::Relaxed) == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            did(&tx, 1, 5, Act::Start { child: 6 });
            did(&tx, 4, 6, Act::End { code: 0, signal: 0 });
            did(&tx, 5, 5, Act::End { code: 0, signal: 0 });
            tx.send(News::Upto(t + 1_000_000_000)).unwrap();
            while MARKS.load(Ordering::Relaxed) == 1 {
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let what = What::One {
            pid: 5,
            agent: "x".into(),
        };
        let mac = Platform {
            mark: Some(|| {
                MARKS.fetch_add(1, Ordering::Relaxed);
            }),
            ..platform(|| false)
        };
        record(what, Agents::new(&[]), &mut s, &rx, &mac).unwrap();
        let rows = load(&s.done[0].0).unwrap().rows;
        assert!(
            rows.iter()
                .any(|r| r.pid == 6 && matches!(r.act, Act::Connect { .. }))
        );
    }

    #[test]
    fn the_wait_follows_the_slowest_source_and_shrinks_again() {
        let least = Duration::from_millis(500);
        let mut b = Behind {
            least,
            worst: Duration::ZERO,
        };
        b.saw(now());
        assert_eq!(b.wait(), least);
        b.saw(now() - 8_000_000_000);
        assert!(b.wait() > Duration::from_secs(11));
        b.saw(1);
        assert!(b.wait() <= MOST.mul_f64(1.5));
        for _ in 0..2000 {
            b.wait();
        }
        assert_eq!(b.wait(), least);
    }

    #[test]
    fn a_connection_gets_the_name_that_was_looked_up_and_its_first_words() {
        let d = tempfile::tempdir().unwrap();
        let (tx, rx) = channel();
        let (mut sink, t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            now(),
        );
        let connect = Act::Connect {
            to: "192.0.2.1:80".into(),
            proto: "tcp".into(),
            host: String::new(),
        };
        let data = b"POST / HTTP/1.1\r\nHost: b.test\r\n\r\nhi".to_vec();
        let piece = |pid| {
            News::Data(Piece {
                t: t + 3,
                pid,
                conn: 7,
                first: true,
                to: "192.0.2.1:80".into(),
                size: data.len() as u64,
                data: data.clone(),
                ..Piece::default()
            })
        };
        for n in [
            piece(5),
            piece(99),
            // Started a moment before it sent something.
            piece(6),
            News::Did(t + 2, 5, 1, Act::Start { child: 6 }),
            News::Did(t + 2, 5, 1, connect),
            News::Name("a.test".into(), "192.0.2.1".parse().unwrap()),
            News::Did(t + 4, 5, 1, Act::End { code: 0, signal: 0 }),
        ] {
            tx.send(n).unwrap();
        }
        let what = What::One {
            pid: 5,
            agent: "x".into(),
        };
        record(what, Agents::new(&[]), &mut sink, &rx, &platform(|| false)).unwrap();
        let rows = load(&sink.done[0].0).unwrap().rows;
        assert!(
            rows.iter()
                .any(|r| matches!(&r.act, Act::Connect { host, .. } if host == "a.test"))
        );
        let held: Vec<_> = rows
            .iter()
            .filter_map(|r| match &r.act {
                Act::Content { name, text, .. } => Some((name.as_str(), text.ends_with("hi"))),
                _ => None,
            })
            .collect();
        assert_eq!(held, [("b.test:80 (192.0.2.1)", true); 2]);
    }

    #[test]
    fn a_short_program_name_gets_its_whole_path() {
        let d = tempfile::tempdir().unwrap();
        let (mut s, (tx, rx), t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            channel(),
            now(),
        );
        let did = |after: u64, pid, act| tx.send(News::Did(t + after, pid, 0, act)).unwrap();
        did(1, 5, Act::Start { child: 6 });
        did(
            2,
            6,
            Act::Program {
                path: "node.exe".into(),
            },
        );
        did(3, 6, Act::End { code: 0, signal: 0 });
        did(4, 5, Act::End { code: 0, signal: 0 });
        let what = What::One {
            pid: 5,
            agent: "x".into(),
        };
        record(what, Agents::new(&[]), &mut s, &rx, &platform(|| false)).unwrap();
        let l = load(&s.done[0].0).unwrap();
        assert!(
            l.rows
                .iter()
                .any(|r| r.act.path() == Some(r"C:\x\node.exe"))
        );
    }

    #[test]
    fn an_agent_that_starts_is_recorded_and_closed_when_the_recorder_stops() {
        let d = tempfile::tempdir().unwrap();
        let (mut s, (tx, rx), t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            channel(),
            now(),
        );
        tx.send(News::Did(
            t,
            5,
            1,
            Act::Program {
                path: "/bin/claude".into(),
            },
        ))
        .unwrap();
        tx.send(News::Did(
            t + 1,
            5,
            1,
            Act::Args {
                args: vec!["claude".into()],
            },
        ))
        .unwrap();
        record(
            What::Every,
            Agents::new(&[]),
            &mut s,
            &rx,
            &platform(|| true),
        )
        .unwrap();
        assert_eq!(load(&s.done[0].0).unwrap().check, Check::Whole);
    }

    #[test]
    fn a_source_that_ends_is_an_error_and_left_programs_do_not_hold_it_open() {
        let d = tempfile::tempdir().unwrap();
        let (mut s, (tx, rx), t) = (
            Sink::new(d.path().into(), crate::record::Keep::default()),
            channel(),
            now(),
        );
        tx.send(News::Did(t, 5, 0, Act::Start { child: 6 }))
            .unwrap();
        tx.send(News::Did(t + 1, 5, 0, Act::End { code: 0, signal: 0 }))
            .unwrap();
        record(
            What::One {
                pid: 5,
                agent: "x".into(),
            },
            Agents::new(&[]),
            &mut s,
            &rx,
            &platform(|| false),
        )
        .unwrap();
        assert_eq!(load(&s.done[0].0).unwrap().check, Check::Whole);
        tx.send(News::Broken("gone".into())).unwrap();
        assert!(
            record(
                What::Every,
                Agents::new(&[]),
                &mut s,
                &rx,
                &platform(|| false)
            )
            .is_err()
        );
    }
}
