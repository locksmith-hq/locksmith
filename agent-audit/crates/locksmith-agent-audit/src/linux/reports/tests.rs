use super::*;
use agent_audit_core::Act;
use agent_audit_core::linux::{Decoder, Out, parse};

const DISK: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];
const HANDLE: [u8; 12] = [4, 0, 0, 0, 1, 0, 0, 0, 9, 9, 9, 9];

/// Without the kernel: what it tells is given by hand.
fn reports(agents: &[(u32, u32)]) -> Reports {
    let nothing = || OwnedFd::from(File::open("/dev/null").unwrap());
    let folder = |h: &[u8]| [&DISK[..], h].concat();
    Reports {
        processes: nothing(),
        files: nothing(),
        connections: None,
        agents: Some(Agents::new(&["my-agent".into()])),
        tracked: Arc::new(Mutex::new(agents.iter().copied().collect())),
        parents: HashMap::from([(10, 1), (11, 10)]),
        lost: Arc::default(),
        disks: HashMap::new(),
        marked: HashSet::new(),
        folders: HashMap::from([(folder(&HANDLE), "/w".into())]),
        ended: vec![],
        refusals: Refusals::new(Path::new("/none")),
        late: HashMap::new(),
    }
}

/// A folder and a name in it, as fanotify writes them.
fn named(kind: u8, name: &str) -> Vec<u8> {
    let mut b = vec![kind, 0, 0, 0];
    b.extend(DISK);
    b.extend(HANDLE);
    b.extend(name.as_bytes());
    b.push(0);
    b.resize(b.len().next_multiple_of(4), 0);
    let long = (b.len() as u16).to_ne_bytes();
    b[2..4].copy_from_slice(&long);
    b
}

fn change(pid: u32, mask: u64, names: &[(u8, &str)]) -> Change {
    let info = names.iter().flat_map(|(k, n)| named(*k, n)).collect();
    Change { pid, mask, info }
}

/// What the recorder makes of it, by process.
fn rows(events: Vec<Box<[u8]>>) -> Vec<(u32, u32, Act)> {
    let mut d = Decoder::default();
    let mut out = vec![];
    for e in &events {
        for o in d.see(&parse(e).expect("an event")) {
            if let Out::Row(root, r) = o {
                out.push((root, r.pid, r.act));
            }
        }
    }
    out
}

fn written(r: &mut Reports, all: Vec<Change>) -> Vec<(u32, u32, Act)> {
    let mut events = vec![];
    r.write_changes(all, &mut |e| {
        events.push(e);
        true
    });
    rows(events)
}

/// A message of the connector: two headers, then the event.
fn told(what: u32, numbers: &[u32]) -> Vec<u8> {
    let mut b = vec![0; 36];
    b.extend(what.to_ne_bytes());
    b.extend([0; 12]);
    b.extend(numbers.iter().flat_map(|n| n.to_ne_bytes()));
    b
}

const NAME: u8 = libc::FAN_EVENT_INFO_TYPE_DFID_NAME;

#[test]
fn files_of_an_agent_are_told_with_their_names_and_those_of_others_are_not() {
    let mut r = reports(&[(10, 10), (11, 10)]);
    let path = |n: &str| format!("/w/{n}");
    let got = written(
        &mut r,
        vec![
            change(11, libc::FAN_CLOSE_NOWRITE, &[(NAME, "read")]),
            change(99, libc::FAN_CLOSE_NOWRITE, &[(NAME, "not ours")]),
            change(
                11,
                libc::FAN_CREATE | libc::FAN_CLOSE_WRITE,
                &[(NAME, "new")],
            ),
            change(10, libc::FAN_CREATE | libc::FAN_ONDIR, &[(NAME, "folder")]),
            change(
                10,
                libc::FAN_CLOSE_NOWRITE | libc::FAN_ONDIR,
                &[(NAME, ".")],
            ),
            change(
                10,
                libc::FAN_RENAME,
                &[
                    (libc::FAN_EVENT_INFO_TYPE_OLD_DFID_NAME, "new"),
                    (libc::FAN_EVENT_INFO_TYPE_NEW_DFID_NAME, "newer"),
                ],
            ),
            change(10, libc::FAN_DELETE, &[(NAME, "newer")]),
        ],
    );
    let of = |pid, act| (10, pid, act);
    assert_eq!(
        got,
        [
            of(11, Act::Read { path: path("read") }),
            of(11, Act::Create { path: path("new") }),
            of(
                11,
                Act::Saved {
                    path: path("new"),
                    size: Some(0)
                }
            ),
            of(
                10,
                Act::Mkdir {
                    path: path("folder")
                }
            ),
            of(
                10,
                Act::Rename {
                    from: path("new"),
                    path: path("newer")
                }
            ),
            of(
                10,
                Act::Delete {
                    path: path("newer")
                }
            ),
        ]
    );
    assert_eq!(r.lost.load(Ordering::Relaxed), 0);
}

#[test]
fn what_the_kernel_could_not_tell_is_counted() {
    let mut r = reports(&[(10, 10)]);
    // It had no room, and a name in a folder that is gone.
    let mut gone = change(10, libc::FAN_CLOSE_WRITE, &[(NAME, "x")]);
    gone.info[20] = 77;
    let cut = change(10, libc::FAN_CLOSE_WRITE, &[]);
    let full = change(0, libc::FAN_Q_OVERFLOW, &[]);
    assert!(written(&mut r, vec![full, gone, cut]).is_empty());
    assert_eq!(r.lost.load(Ordering::Relaxed), 3);
}

#[test]
fn a_process_is_followed_from_its_agent_to_its_end() {
    let mut r = reports(&[(10, 10)]);
    let mut events = vec![];
    let program = Program {
        path: "/usr/bin/my-agent".into(),
        args: b"my-agent\0-x\0".to_vec(),
        call: vec![b"CODEX_TOOL_CALL_ID=c1".to_vec()],
    };
    let all = vec![
        Process::Fork {
            parent: 10,
            child: 12,
        },
        Process::Fork {
            parent: 98,
            child: 99,
        },
        Process::Exec {
            pid: 12,
            made_of: None,
        },
        Process::Exit { pid: 12, code: 256 },
        // An agent that starts by itself.
        Process::Exec {
            pid: 99,
            made_of: Some(program),
        },
    ];
    let ends = r.write_processes(all, &mut |e| {
        events.push(e);
        true
    });
    assert_eq!(ends, [(12, 256)]);
    assert!(
        events
            .iter()
            .any(|e| parse(e).unwrap().kind == Kind::Begin && e.ends_with(b"my-agent"))
    );
    let got = rows(events);
    assert_eq!(got[0], (10, 10, Act::Start { child: 12 }));
    assert_eq!(got[1], (10, 12, Act::Gap { lost: 1 }));
    let args = vec!["my-agent".to_owned(), "-x".to_owned()];
    assert!(got.contains(&(99, 99, Act::Args { args })));
    assert!(got.contains(&(99, 99, Act::ForCall { id: "c1".into() })));
    assert_eq!((r.root(12), r.root(99)), (Some(10), Some(99)));
}

#[test]
fn messages_of_the_connector_are_read_and_threads_left_out() {
    let fork = |child, group| process(&told(1, &[10, 10, child, group]));
    assert!(matches!(
        fork(12, 12),
        Some(Process::Fork {
            parent: 10,
            child: 12
        })
    ));
    assert!(fork(13, 12).is_none());
    let end = 0x8000_0000;
    let exit = |thread| process(&told(end, &[thread, 12, 9, 17]));
    assert!(matches!(exit(12), Some(Process::Exit { pid: 12, code: 9 })));
    assert!(exit(13).is_none());
    let me = std::process::id();
    let Some(Process::Exec {
        made_of: Some(p), ..
    }) = process(&told(2, &[me, me]))
    else {
        panic!("this program runs")
    };
    assert_eq!(p.path, std::env::current_exe().unwrap());
    assert!(!p.args.is_empty() && p.call.is_empty());
    for cut in 0..50 {
        assert!(process(&told(1, &[10, 10, 12, 12])[..cut]).is_none());
    }
    assert!(process(&told(4, &[1, 2, 3, 4])).is_none());
}

/// With the real kernel, where this account may ask it.
#[test]
fn an_administrator_is_told_of_a_file_and_of_who_wrote_it() {
    let table = Table::default();
    let Ok(mut r) = Reports::open(None, table.clone(), Refusals::new(Path::new("/none"))) else {
        return;
    };
    let me = std::process::id();
    table.lock().unwrap().insert(me, me);
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("mine"), "x").unwrap();
    let ran = std::process::Command::new("true").status().unwrap();
    assert!(ran.success());
    let mut events = vec![];
    for _ in 0..3 {
        r.look(&mut |e| {
            events.push(e);
            true
        });
    }
    let got = rows(events);
    let saved =
        |a: &Act| matches!(a, Act::Saved { path, size: Some(1) } if path.ends_with("/mine"));
    assert!(got.iter().any(|(_, pid, a)| *pid == me && saved(a)));
    let child = got.iter().find_map(|(_, _, a)| match a {
        Act::Start { child } => Some(*child),
        _ => None,
    });
    let over = |a: &Act| matches!(a, Act::End { code: 0, signal: 0 });
    assert!(got.iter().any(|(_, pid, a)| Some(*pid) == child && over(a)));
}

#[test]
fn what_the_guard_refused_is_told_also_when_the_process_is_over() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir(d.path().join("guard")).unwrap();
    let mut r = reports(&[(11, 10)]);
    r.refusals = Refusals::new(d.path());
    r.late.insert(12, (10, 11, Instant::now()));
    let line = |pid: u32| {
        let path = "/h/.aws/credentials";
        let t = now();
        serde_json::json!({"t": t, "pid": pid, "ppid": 1, "do": "secret_read", "path": path, "program": "cat", "refused": true})
    };
    let all = [line(11), line(12), line(99)].map(|l| format!("{l}\n"));
    std::fs::write(d.path().join("guard/refused.jsonl"), all.concat()).unwrap();
    let mut events = vec![];
    for _ in 0..2 {
        r.write_refusals(&mut |e| {
            events.push(e);
            true
        });
    }
    let told = rows(events);
    let who: Vec<_> = told.iter().map(|(root, pid, _)| (*root, *pid)).collect();
    assert_eq!(who, [(10, 11), (10, 12)]);
    let refused = |a: &Act| matches!(a, Act::SecretRead { path, refused: true, .. } if path == "/h/.aws/credentials");
    assert!(told.iter().all(|(_, _, a)| refused(a)));
}
