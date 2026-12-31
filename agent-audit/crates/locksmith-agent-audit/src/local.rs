//! Reading recordings on the computer itself, for the desktop app. The folder is an administrator's, so the recorder hands
//! out what is in it: only to be read, over a socket of this computer, and to each account only what agents did as that
//! account. Nothing of it goes over a network. The account comes from the system and from the recording's first row, never
//! from who asks.
//!
//! One line is asked, and the answer ends with the connection:
//! - `list`: `ok`, then a line for each recording: `{"name":…,"size":…,"open":…}`; `open` while it is written
//! - `read NAME FROM TO`: `ok SIZE`, then those bytes of it
//! - `recordings {…}`, `changes {…}`, `working`, `secrets`, `temporary` and `place {…}`: what the index knows
//!   (`src/asked.rs`); `changes` has only the recordings that are new or other than in the answer before
//! - `sends`: `ok yes` or `ok no`, whether this computer also sends its recordings to a server
//! - `late`: `ok MINUTES`, how late the system tells what happens (`src/late.rs`); `ok 0` when it is on time
//! - `follow`: `ok`, and the connection stays: a line `written` each time something was added to a recording of this account,
//!   `sent` each time the server took some of one, and `late` when that has another answer than before. It says that there
//!   is news, never what: who follows asks again.
//!   Only of what this program records: `run` is a program of its own, whose recordings `list` has without such news.
//!
//! - `open`: `ok`, and the connection stays for as long as the app is open. A line `quit` on it says that the user quits
//!   the app, and is answered `ok` when that counts (`src/quit.rs`)
//! - `after-quit`: `ok keep`, `ok stop` or `ok locked`, whether the recorder goes on after that; `after-quit keep` makes it
//! - `pauses`: `ok`, then `{"from":…,"to":…}` for each time nothing was recorded because of it, in milliseconds
//!
//! Anything else, and a recording of somebody else, is answered `no`.
use crate::{Fail, quit, safe, send};
use agent_audit_core::store::in_use;
use agent_audit_core::{Act, Row};
use std::io::{BufRead, BufReader, ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// In a folder only an administrator can write in, so no other program can answer there.
const SOCKET: &str = if cfg!(target_os = "macos") {
    crate::service::SOCKET_MACOS
} else {
    crate::service::SOCKET_LINUX
};
/// Answers at one time. More wait for nothing: they are closed.
const MOST: usize = 8;
/// The longest question, in bytes. A search can name many projects.
const LONGEST: u64 = 64 << 10;
/// How long one who asks may take.
const PATIENCE: Duration = Duration::from_secs(10);
/// Who can follow at one time: one account, and all of them.
const FOLLOW: usize = 8;
const FOLLOW_ALL: usize = 64;

/// Open apps, of everybody.
pub const MOST_APPS: usize = 64;

/// What is told to who follows.
pub const WRITTEN: &str = "written\n";
pub const SENT: &str = "sent\n";
#[cfg(any(test, target_os = "macos"))]
pub const LATE: &str = "late\n";

/// The connections of those who follow, by account. They have no thread: the one that has news writes it.
static FOLLOWERS: Mutex<Vec<(String, UnixStream)>> = Mutex::new(vec![]);

/// Tells those who follow this account's recordings. It never waits: who did not read the last news yet has some already.
pub fn tell(user: &str, news: &str) {
    let mut all = FOLLOWERS.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain_mut(|(who, c)| who != user || user.is_empty() || !gone(c.write(news.as_bytes())));
}

/// Tells everybody who follows.
pub fn tell_all(news: &str) {
    let mut all = FOLLOWERS.lock().unwrap_or_else(PoisonError::into_inner);
    all.retain_mut(|(_, c)| !gone(c.write(news.as_bytes())));
}

/// Whether anybody follows, of any account.
pub fn followed() -> bool {
    FOLLOWERS.lock().is_ok_and(|all| !all.is_empty())
}

/// The same about a recording that is only known by its name.
pub fn tell_of(folder: &Path, name: &str, news: &str) {
    let nobody = FOLLOWERS.lock().map_or(true, |all| all.is_empty());
    if !nobody && let Some((user, _)) = whose(folder, name) {
        tell(&user, news);
    }
}

/// Whether the other side hung up.
fn gone(done: std::io::Result<usize>) -> bool {
    done.map_or_else(|e| e.kind() != ErrorKind::WouldBlock, |n| n == 0)
}

/// Keeps this connection for [`tell`]. False when too many are kept.
fn follow(who: String, mut c: UnixStream) -> std::io::Result<bool> {
    c.set_nonblocking(true)?;
    let mut all = FOLLOWERS.lock().unwrap_or_else(PoisonError::into_inner);
    // Those that hung up while there was no news.
    all.retain_mut(|(_, c)| !gone(c.read(&mut [0; 64])));
    if all.len() >= FOLLOW_ALL || all.iter().filter(|f| f.0 == who).count() >= FOLLOW {
        return Ok(false);
    }
    // Under the lock, so that no news comes before it.
    c.write_all(b"ok\n")?;
    all.push((who, c));
    drop(all);
    crate::index::wake();
    Ok(true)
}

/// What an account hears from now on, for a test of what tells it. Its name must be of that test only.
#[cfg(test)]
pub fn hears(who: &str) -> impl FnMut() -> String + use<> {
    let (mut c, kept) = UnixStream::pair().unwrap();
    assert!(follow(who.into(), kept).unwrap());
    c.set_nonblocking(true).unwrap();
    let mut ok = [0; 3];
    c.read_exact(&mut ok).unwrap();
    move || {
        let mut heard = vec![];
        // Ends with an error, because nobody hung up.
        let _ = c.read_to_end(&mut heard);
        String::from_utf8(heard).unwrap()
    }
}

/// Answers beside the recording for as long as this program runs. It records on when this cannot be.
pub fn start(folder: PathBuf) {
    if let Err(e) = listen(Path::new(SOCKET), folder) {
        eprintln!("The app cannot show recordings of this computer: {e}");
    }
}

/// The socket, when the system made it, to start the recorder with the first question.
#[cfg(target_os = "linux")]
fn given() -> Option<UnixListener> {
    use std::os::fd::FromRawFd;
    let is = |name: &str, value: &str| std::env::var(name).is_ok_and(|v| v == value);
    if !is("LISTEN_PID", &std::process::id().to_string()) || !is("LISTEN_FDS", "1") {
        return None;
    }
    // SAFETY: systemd gives the first one this number, to this process only, and nothing else here takes it. What the
    // recorder starts does not get it.
    unsafe {
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        Some(UnixListener::from_raw_fd(3))
    }
}

#[cfg(target_os = "macos")]
fn given() -> Option<UnixListener> {
    use std::os::fd::FromRawFd;
    unsafe extern "C" {
        fn launch_activate_socket(
            name: *const libc::c_char,
            fds: *mut *mut libc::c_int,
            count: *mut usize,
        ) -> libc::c_int;
    }
    let (mut fds, mut count) = (std::ptr::null_mut(), 0);
    // SAFETY: launchd gives an array of `count` open files, which is ours to free. Each is this process's own.
    unsafe {
        if launch_activate_socket(c"Recordings".as_ptr(), &raw mut fds, &raw mut count) != 0
            || fds.is_null()
        {
            return None;
        }
        let first = (count > 0).then(|| *fds);
        libc::free(fds.cast());
        first.map(|fd| {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            UnixListener::from_raw_fd(fd)
        })
    }
}

fn listen(at: &Path, folder: PathBuf) -> std::io::Result<()> {
    if let Some(listener) = given() {
        listener.set_nonblocking(false)?;
        serve(listener, folder);
        return Ok(());
    }
    if let Some(around) = at.parent().filter(|p| !p.exists()) {
        std::fs::create_dir(around)?;
        std::fs::set_permissions(around, PermissionsExt::from_mode(0o755))?;
    }
    // Of a recorder before this one.
    let _ = std::fs::remove_file(at);
    let listener = UnixListener::bind(at)?;
    // Everybody may ask. What is answered depends on who does.
    std::fs::set_permissions(at, PermissionsExt::from_mode(0o666))?;
    serve(listener, folder);
    Ok(())
}

fn serve(listener: UnixListener, folder: PathBuf) {
    std::thread::spawn(move || {
        let now = Arc::new(AtomicUsize::new(0));
        for c in listener.incoming() {
            let Ok(c) = c else {
                // Out of file numbers, for instance.
                std::thread::sleep(Duration::from_secs(1));
                continue;
            };
            if now.load(Ordering::Acquire) >= MOST {
                continue;
            }
            now.fetch_add(1, Ordering::AcqRel);
            let (now, folder) = (now.clone(), folder.clone());
            std::thread::spawn(move || {
                after_the_agent();
                // One who hangs up early is no news.
                let _ = answer(c, &folder);
                now.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });
}

/// On a thread of its own, so that it is none of the few that answer.
fn open_apart(c: UnixStream) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(move || {
        // An app that is gone is no news here: `quit.rs` knows it.
        let _ = open(c);
    })?;
    Ok(())
}

/// Stays for as long as the app is open. Then what it was told last is known.
fn open(c: UnixStream) -> std::io::Result<()> {
    let Some(app) = quit::opened(peer_pid(&c)?) else {
        return (&c).write_all(b"no\n");
    };
    let mut told = (&c).write_all(b"ok\n").and(c.set_read_timeout(None));
    let mut lines = BufReader::new((&c).take(LONGEST));
    let mut line = String::new();
    while told.is_ok() && matches!(lines.read_line(&mut line), Ok(n) if n > 0) {
        let good = line == "quit\n" && quit::quits(app);
        told = (&c).write_all(if good { b"ok\n" } else { b"no\n" });
        line.clear();
    }
    quit::gone(app);
    told
}

/// The agent's own work goes first. On Linux this counts for this thread.
pub fn after_the_agent() {
    #[cfg(target_os = "linux")]
    // SAFETY: takes numbers only.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, 5);
    }
}

fn answer(mut c: UnixStream, folder: &Path) -> Result<(), Fail> {
    c.set_read_timeout(Some(PATIENCE))?;
    c.set_write_timeout(Some(PATIENCE))?;
    let who = crate::platform::name_of(peer(&c)?);
    let mut asked = String::new();
    BufReader::new(c.try_clone()?)
        .take(LONGEST)
        .read_line(&mut asked)?;
    let (what, about) = asked.trim().split_once(' ').unwrap_or((asked.trim(), ""));
    if let Some(answer) = crate::asked::answer(folder, &who, what, about) {
        c.write_all(answer.as_deref().unwrap_or("no\n").as_bytes())?;
        return Ok(());
    }
    let words: Vec<&str> = asked.split_whitespace().collect();
    match words.as_slice() {
        ["list"] => {
            let mut out = String::from("ok\n");
            for f in std::fs::read_dir(folder)?.flatten() {
                let name = f.file_name().to_string_lossy().into_owned();
                if let Some(file) = of(&who, folder, &name) {
                    let size = file.metadata()?.len();
                    // One without an end that nobody writes was cut off.
                    let open = in_use(&f.path());
                    out += &serde_json::json!({ "name": name, "size": size, "open": open })
                        .to_string();
                    out.push('\n');
                }
            }
            c.write_all(out.as_bytes())?;
        }
        ["read", name, from, to] => {
            let (Some(mut file), Ok(from), Ok(to)) =
                (of(&who, folder, name), from.parse(), to.parse::<u64>())
            else {
                c.write_all(b"no\n")?;
                return Ok(());
            };
            writeln!(c, "ok {}", file.metadata()?.len())?;
            file.seek(SeekFrom::Start(from))?;
            std::io::copy(&mut file.take(to.saturating_sub(from)), &mut c)?;
        }
        ["sends"] => {
            let sends = send::Server::read(folder).is_some();
            writeln!(c, "ok {}", if sends { "yes" } else { "no" })?;
        }
        ["late"] => writeln!(c, "ok {}", crate::late::minutes())?,
        ["open"] => open_apart(c)?,
        ["after-quit"] => writeln!(c, "ok {}", quit::after(folder).word())?,
        ["after-quit", "keep"] => {
            quit::keep(folder)?;
            c.write_all(b"ok\n")?;
        }
        ["pauses"] => {
            let mut out = String::from("ok\n");
            for p in quit::pauses(folder) {
                out += &serde_json::to_string(&p)?;
                out.push('\n');
            }
            c.write_all(out.as_bytes())?;
        }
        ["follow"] => {
            if !follow(who, c.try_clone()?)? {
                c.write_all(b"no\n")?;
            }
        }
        _ => c.write_all(b"no\n")?,
    }
    Ok(())
}

/// This recording, when it is one of what agents did as `who`.
fn of(who: &str, folder: &Path, name: &str) -> Option<std::fs::File> {
    whose(folder, name)
        .filter(|(user, _)| user == who)
        .map(|(_, file)| file)
}

/// The account a recording is of, as its first row says, and the recording. None when it does not say.
fn whose(folder: &Path, name: &str) -> Option<(String, std::fs::File)> {
    if !send::good_name(name) || !name.ends_with(".jsonl") {
        return None;
    }
    let mut file = safe::open(&folder.join(name)).ok()?;
    let mut first = vec![];
    BufReader::new(&mut file)
        .take(64 << 10)
        .read_until(b'\n', &mut first)
        .ok()?;
    let row: Row = serde_json::from_slice(&first).ok()?;
    match row.act {
        Act::Recording { user, .. } if !user.is_empty() => Some((user, file)),
        _ => None,
    }
}

/// The program on the other side, as the system knows it.
fn peer_pid(c: &UnixStream) -> std::io::Result<u32> {
    #[cfg(target_os = "linux")]
    return Ok(credentials(c)?.pid.cast_unsigned());
    #[cfg(target_os = "macos")]
    {
        let (mut pid, mut size) = (
            0 as libc::pid_t,
            size_of::<libc::pid_t>() as libc::socklen_t,
        );
        // SAFETY: the system writes at most `size` bytes in `pid`, which both live until the call is over.
        let bad = unsafe {
            libc::getsockopt(
                c.as_raw_fd(),
                libc::SOL_LOCAL,
                libc::LOCAL_PEERPID,
                (&raw mut pid).cast(),
                &raw mut size,
            )
        };
        if bad != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(pid.cast_unsigned())
    }
}

/// The account of the program on the other side, as the system knows it.
#[cfg(target_os = "linux")]
fn peer(c: &UnixStream) -> std::io::Result<u32> {
    Ok(credentials(c)?.uid)
}

#[cfg(target_os = "linux")]
fn credentials(c: &UnixStream) -> std::io::Result<libc::ucred> {
    let mut who = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut size = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the system writes at most `size` bytes in `who`, which both live until the call is over.
    let bad = unsafe {
        libc::getsockopt(
            c.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut who).cast(),
            &raw mut size,
        )
    };
    if bad == 0 {
        Ok(who)
    } else {
        Err(std::io::Error::last_os_error())
    }
}
#[cfg(not(target_os = "linux"))]
fn peer(c: &UnixStream) -> std::io::Result<u32> {
    let (mut uid, mut gid) = (u32::MAX, 0);
    // SAFETY: the system writes two numbers, which live until the call is over.
    if unsafe { libc::getpeereid(c.as_raw_fd(), &raw mut uid, &raw mut gid) } == 0 {
        Ok(uid)
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use agent_audit_core::store::Writer;

    pub fn recording(folder: &Path, name: &str, user: &str) -> String {
        let path = folder.join(name);
        let mut w = Writer::create(&path).unwrap();
        w.put(Row {
            t: 1,
            pid: 1,
            ppid: 0,
            linked: false,
            act: Act::Recording {
                agent: "Codex".into(),
                platform: "linux".into(),
                version: "0".into(),
                folder: "/p".into(),
                user: user.into(),
            },
        })
        .unwrap();
        w.flush().unwrap();
        std::fs::read_to_string(path).unwrap()
    }

    fn ask(at: &Path, words: &str) -> String {
        let mut c = UnixStream::connect(at).unwrap();
        writeln!(c, "{words}").unwrap();
        let mut said = String::new();
        c.read_to_string(&mut said).unwrap();
        said
    }

    #[test]
    fn the_app_stays_connected_and_another_program_cannot_quit_for_it() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path().join("kept");
        std::fs::create_dir(&folder).unwrap();
        let at = d.path().join("run/r.sock");
        listen(&at, folder.clone()).unwrap();

        let mut app = UnixStream::connect(&at).unwrap();
        let mut said = BufReader::new(app.try_clone().unwrap());
        let mut answer = |app: &mut UnixStream, word: &str| {
            app.write_all(word.as_bytes()).unwrap();
            let mut line = String::new();
            said.read_line(&mut line).unwrap();
            line
        };
        assert_eq!(answer(&mut app, "open\n"), "ok\n");
        // This test is not the app.
        assert_eq!(answer(&mut app, "quit\n"), "no\n");
        assert_eq!(answer(&mut app, "something\n"), "no\n");

        assert_eq!(ask(&at, "after-quit"), "ok keep\n");
        quit::stop(&folder).unwrap();
        assert_eq!(ask(&at, "after-quit"), "ok stop\n");
        // Only an administrator makes it stop.
        assert_eq!(ask(&at, "after-quit stop"), "no\n");
        assert_eq!(ask(&at, "after-quit keep"), "ok\n");
        assert_eq!(ask(&at, "after-quit"), "ok keep\n");

        assert_eq!(ask(&at, "pauses"), "ok\n");
        quit::pause(&folder).unwrap();
        quit::resume(&folder).unwrap();
        let said = ask(&at, "pauses");
        assert!(
            said.starts_with("ok\n{\"from\":") && said.contains("\"to\":"),
            "{said}"
        );
    }

    #[test]
    fn each_account_reads_only_its_own_recordings() {
        let d = tempfile::tempdir().unwrap();
        let folder = d.path().join("kept");
        std::fs::create_dir(&folder).unwrap();
        // SAFETY: only reads a number.
        let me = crate::platform::name_of(unsafe { libc::geteuid() });
        let (mine, theirs, old) = (
            "2026-12-27T100000-codex-1.jsonl",
            "2026-12-27T100001-codex-2.jsonl",
            "2026-12-27T100002-codex-3.jsonl",
        );
        let text = recording(&folder, mine, &me);
        recording(&folder, theirs, "somebody-else");
        // From before the account was kept.
        recording(&folder, old, "");
        std::fs::write(folder.join("2026-12-27-notes.txt"), "x").unwrap();
        std::os::unix::fs::symlink(folder.join(mine), folder.join("2026-link.jsonl")).unwrap();
        let at = d.path().join("run/r.sock");
        listen(&at, folder.clone()).unwrap();

        let size = text.len();
        let list = ask(&at, "list");
        assert_eq!(
            list,
            format!("ok\n{{\"name\":\"{mine}\",\"open\":false,\"size\":{size}}}\n")
        );
        assert_eq!(
            ask(&at, &format!("read {mine} 0 99999")),
            format!("ok {size}\n{text}")
        );
        assert_eq!(
            ask(&at, &format!("read {mine} 2 5")),
            format!("ok {size}\n{}", &text[2..5])
        );
        assert_eq!(
            ask(&at, &format!("read {mine} 9 5")),
            format!("ok {size}\n")
        );
        for no in [
            format!("read {theirs} 0 9"),
            format!("read {old} 0 9"),
            "read 2026-link.jsonl 0 9".into(),
            "read 2026-none.jsonl 0 9".into(),
            format!("read ../kept/{mine} 0 9"),
            format!("read {mine} -1 9"),
            format!("delete {mine}"),
            String::new(),
        ] {
            assert_eq!(ask(&at, &no), "no\n", "{no}");
        }
        // What the index knows is told by account too.
        assert_eq!(ask(&at, "working"), "no\n");
        let mut index = crate::index::Index::open(&folder).unwrap();
        index.look(&folder, |_| {}).unwrap();
        let said = ask(&at, "recordings {\"most\": 9}");
        assert_eq!(said.lines().count(), 2, "{said}");
        assert!(said.starts_with("ok 0\n") && said.contains(mine));
        assert_eq!(ask(&at, "sends"), "ok no\n");
        assert_eq!(ask(&at, "late"), "ok 0\n");
        std::fs::write(folder.join("server.conf"), "# https://a.test 2026\n").unwrap();
        assert_eq!(ask(&at, "sends"), "ok yes\n");
    }

    /// One who follows, after the `ok`. A program that another test starts has the connections of this one too, until it
    /// runs, so a place can be free a moment after its connection was dropped.
    fn following(at: &Path) -> BufReader<UnixStream> {
        let until = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let mut c = UnixStream::connect(at).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            writeln!(c, "follow").unwrap();
            let mut c = BufReader::new(c);
            let said = next(&mut c);
            if said == "ok\n" {
                return c;
            }
            assert!(std::time::Instant::now() < until, "{said:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn next(c: &mut BufReader<UnixStream>) -> String {
        let mut line = String::new();
        c.read_line(&mut line).unwrap();
        line
    }

    /// One test, because all of them share the list of who follows.
    #[test]
    fn who_follows_hears_of_news_in_its_own_recordings_and_of_nobody_elses() {
        let d = tempfile::tempdir().unwrap();
        // SAFETY: only reads a number.
        let me = crate::platform::name_of(unsafe { libc::geteuid() });
        let (mine, theirs) = (
            "2026-12-27T100000-codex-1.jsonl",
            "2026-12-27T100001-codex-2.jsonl",
        );
        recording(d.path(), mine, &me);
        recording(d.path(), theirs, "somebody-else");
        let at = d.path().join("r.sock");
        listen(&at, d.path().into()).unwrap();
        let mut c = following(&at);
        // Everybody else's first: had it been told, it would come before the rest.
        tell("somebody-else", "theirs\n");
        tell("", "theirs\n");
        tell_of(d.path(), theirs, "theirs\n");
        tell_of(d.path(), "2026-none.jsonl", "theirs\n");
        tell_of(d.path(), mine, SENT);
        // Another test's recorder may write at the same time as the same account.
        let mut first = next(&mut c);
        while first == WRITTEN {
            first = next(&mut c);
        }
        assert_eq!(first, SENT);

        // The recorder itself: what it writes is told once it is in the file, and so is the end.
        let mut s = crate::record::Sink::new(d.path().into(), crate::record::Keep::default());
        // A program of this account: the recording is of who runs it.
        let pid = std::process::id();
        s.begin(pid, "Codex", 1_800_000_000_000_000_000);
        s.flush().unwrap();
        let of: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .filter_map(|f| f.unwrap().file_name().into_string().ok())
            .filter_map(|name| Some((whose(d.path(), &name)?.0, name)))
            .collect();
        // Nothing new.
        s.flush().unwrap();
        tell(&me, "x\n");
        let mut heard = vec![];
        while heard.last().is_none_or(|l| l != "x\n") {
            heard.push(next(&mut c));
        }
        assert!(
            heard.len() > 1 && heard[0] == WRITTEN,
            "{me} heard {heard:?} of {of:?}"
        );
        s.end(pid, 0);
        assert_eq!(next(&mut c), WRITTEN);

        // One that never reads does not stop the recorder.
        let lazy = following(&at);
        for _ in 0..200_000 {
            tell(&me, SENT);
        }
        drop((lazy, c));

        // The places of those that hung up are free again, and there are only so many.
        let all: Vec<_> = (0..FOLLOW).map(|_| following(&at)).collect();
        assert_eq!(ask(&at, "follow"), "no\n");
        // Following takes none of the places of the other questions.
        assert!(ask(&at, "list").starts_with("ok\n"));
        drop(all);
        following(&at);
    }

    #[test]
    fn a_new_recorder_takes_the_place_of_the_one_before() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("r.sock");
        drop(UnixListener::bind(&at).unwrap());
        // A program that another test starts has it too, until it runs.
        while UnixStream::connect(&at).is_ok() {
            std::thread::sleep(Duration::from_millis(1));
        }
        listen(&at, d.path().into()).unwrap();
        assert_eq!(ask(&at, "list"), "ok\n");
        assert_eq!(
            std::fs::metadata(&at).unwrap().permissions().mode() & 0o777,
            0o666
        );
        assert!(listen(&d.path().join("no/folder/r.sock"), d.path().into()).is_err());
    }
}
