//! Machines that nobody sets up by hand: cloud agents, build machines, containers, servers. One command, `start`, which can
//! be run at every start of the machine and does only what is missing. The machine joins the workspace with a key that many
//! share and gets a token of its own. Where there is no service manager, a small program keeps the recorder running.
//!
//! What a cloud agent's setup made is often copied to every later session, without the programs that ran. So the key and
//! the choices are kept, readable by an administrator only, and the first hook an agent calls starts the recorder again: a
//! prompt comes before every action. A copy is another machine, and joins again.
use crate::beside::Beside;
use crate::place::Place;
use crate::record::{Keep, is_admin};
use crate::send::{self, Server};
use crate::{Fail, safe, service};
use std::cell::RefCell;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// The choices, and which machine they were made on.
const FILE: &str = "start.json";
/// What the recorder says when no service manager keeps it.
const LOG: &str = "agent-audit.log";
/// One at a time: an agent can call several hooks at once.
const LOCK: &str = "start.lock";
/// When a hook last tried in vain. Every tool call would wait for the next try otherwise.
const FAILED: &str = "start.failed";
const TRY_AGAIN: Duration = Duration::from_secs(60);
/// Without `--key-from`.
pub const KEY: &str = "LOCKSMITH_AGENT_AUDIT_KEY";
const KEY_BEGINS: &str = "lsenr_";
/// How long the recorder takes at most until it records.
const READY: Duration = Duration::from_secs(30);
/// How long it takes at most to end: it reads what is left, sends it, and lets go of the kernel.
const STOPPED: Duration = Duration::from_secs(30);
/// With nobody waiting for it: one that ends sooner after its first start never worked.
const NEVER_WORKED: Duration = Duration::from_secs(5);
const LONGEST_WAIT: Duration = Duration::from_secs(30);

/// What was asked for, to do the same again.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
struct Asked {
    url: String,
    name: Option<String>,
    /// `None`: as the machine looks.
    short_lived: Option<bool>,
    /// Of `watch`.
    options: Vec<String>,
    /// The machine that joined.
    machine: String,
}

/// What `start` was given.
#[derive(Default)]
pub struct Choice<'a> {
    pub url: Option<&'a str>,
    pub key: Option<&'a Path>,
    pub name: Option<String>,
    pub short_lived: Option<bool>,
    /// Records in this program until it is ended, for a container of its own.
    pub foreground: bool,
    pub agents: &'a [String],
    pub keep: Keep,
}

impl Asked {
    fn read(folder: &Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(folder.join(FILE)).ok()?).ok()
    }

    fn write(&self, folder: &Path) -> Result<(), Fail> {
        let file = folder.join(FILE);
        let _ = std::fs::remove_file(&file);
        Ok(
            agent_audit_core::store::create_private(&file)?
                .write_all(&serde_json::to_vec(self)?)?,
        )
    }
}

pub fn has_systemd() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Which machine this is. A copy of its files, or of an image it was made from, is another one: a machine that stays has
/// a number of its own, and one without a service manager is told by when it started. One that is said to stay, such as a
/// node of a cluster that keeps the recorder's folder, is the same after a restart.
fn machine(lasting: bool) -> String {
    let text = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    if has_systemd() {
        return text("/etc/machine-id").trim().into();
    }
    if lasting {
        return "lasting".into();
    }
    // Containers of one computer share its boot, but not the moment their first program started.
    let started = began(1).unwrap_or_default();
    format!(
        "{} {started}",
        text("/proc/sys/kernel/random/boot_id").trim()
    )
}

/// Whether it is thrown away after its work.
fn short_lived(var: &dyn Fn(&str) -> Option<String>, systemd: bool) -> bool {
    match var("RUNNER_ENVIRONMENT").as_deref() {
        Some("self-hosted") => !systemd,
        Some(_) => true,
        None => !systemd || var("CI").is_some(),
    }
}

/// A name that says where the machine is, for the list of computers.
fn name(var: &dyn Fn(&str) -> Option<String>, host: &str) -> String {
    let with = |what: &str, id: Option<String>| match id {
        Some(id) => format!("{what} {id}"),
        None => what.to_owned(),
    };
    let name = if var("CLAUDE_CODE_REMOTE").is_some() {
        with("Claude Code", var("CLAUDE_CODE_REMOTE_SESSION_ID"))
    } else if var("GITHUB_ACTIONS").is_some() {
        let run = var("GITHUB_RUN_ID").map(|r| format!("run {r}"));
        let parts: Vec<_> = [var("GITHUB_REPOSITORY"), run]
            .into_iter()
            .flatten()
            .collect();
        with("GitHub Actions", Some(parts.join(" ")))
    } else if let Some(c) = var("CODESPACE_NAME") {
        with("Codespace", Some(c))
    } else {
        host.trim().to_owned()
    };
    let name: String = name.chars().filter(|c| !c.is_control()).take(100).collect();
    match name.trim() {
        "" => "A machine without a name".into(),
        n => n.into(),
    }
}

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The key, if one was given. It is only ever in a file of `curl`, as a computer's token.
fn key(from: Option<&Path>) -> Result<Option<Zeroizing<String>>, Fail> {
    let mut key = Zeroizing::new(String::with_capacity(512));
    if let Some(f) = from {
        // A buffer of one byte, so no copy of the key stays in memory.
        BufReader::with_capacity(1, std::fs::File::open(f)?)
            .take(500)
            .read_line(&mut key)?;
    } else if let Ok(k) = std::env::var(KEY).map(Zeroizing::new)
        && !k.is_empty()
    {
        key.push_str(&k);
    } else {
        return Ok(None);
    }
    if !send::good_token(key.trim(), KEY_BEGINS) {
        return Err(format!("an enrollment key starts with {KEY_BEGINS}").into());
    }
    Ok(Some(Zeroizing::new(key.trim().to_owned())))
}

/// Joins with the kept key, unless this machine did already and its token still works.
fn join(folder: &Path, asked: &Asked, before: Option<&Asked>) -> Result<bool, Fail> {
    let joined = before.is_some_and(|b| b.machine == asked.machine && b.url == asked.url);
    if joined
        && let Some(s) = Server::read(folder)
        && s.url == asked.url
    {
        match s.known() {
            Ok(false) => {}
            Ok(true) => return Ok(false),
            // It records without the server too, and sends later.
            Err(e) => {
                eprintln!("{}: {e}. What is recorded is sent when it answers.", s.url);
                return Ok(false);
            }
        }
    }
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let name = asked.name.clone().unwrap_or_else(|| name(&var, &host));
    let short = asked
        .short_lived
        .unwrap_or_else(|| short_lived(&var, has_systemd()));
    send::enrol(folder, &asked.url, &name, short)?;
    println!("Joined {} as \"{name}\".", asked.url);
    Ok(true)
}

/// The machine is in the workspace, and what was asked is kept to do the same again.
fn ready(folder: &Path, choice: &Choice<'_>) -> Result<Asked, Fail> {
    let before = Asked::read(folder);
    let asked = match (choice.url, &before) {
        (Some(url), _) => {
            let agents = choice.agents.iter().cloned();
            let mut options = choice.keep.options();
            options.extend(agents.flat_map(|a| ["--agent".into(), a]));
            Asked {
                url: send::server_url(url)?,
                name: choice.name.clone(),
                short_lived: choice.short_lived,
                options,
                machine: machine(choice.short_lived == Some(false)),
            }
        }
        (None, Some(b)) => Asked {
            machine: machine(b.short_lived == Some(false)),
            ..b.clone()
        },
        (None, None) => return Err("say which server: start https://SERVER".into()),
    };
    if let Some(k) = key(choice.key)? {
        send::keep_key(folder, &asked.url, &k)?;
    } else if !send::has_key(folder, &asked.url) {
        return Err(format!(
            "it needs an enrollment key: set {KEY}, or give a file with --key-from"
        )
        .into());
    }
    join(folder, &asked, before.as_ref())?;
    asked.write(folder)?;
    Ok(asked)
}

/// `start`: joins, installs and records, and waits until it does.
pub fn start(place: &Place, choice: Choice<'_>) -> Result<(), Fail> {
    if !is_admin() {
        return Err("this needs administrator rights".into());
    }
    let folder = place.prepare()?;
    let lock = std::fs::File::create(folder.join(LOCK))?;
    lock.lock()?;
    let asked = ready(&folder, &choice)?;
    if has_systemd() && !choice.foreground {
        return service::ensure(place, &asked.options);
    }
    if keeper().is_some() {
        println!("Every agent on this computer is recorded already.");
        return Ok(());
    }
    service::put_program()?;
    if choice.foreground {
        let mut c = keeper_command(&service::program_here(), place, &asked.options);
        drop(lock);
        return Err(format!("the recorder did not start: {}", c.exec()).into());
    }
    let keeper = keeper_command(&service::program_here(), place, &asked.options);
    begin(keeper, &folder)?;
    service::hooks();
    // The hook that began this may not have waited for it.
    let _ = std::fs::remove_file(folder.join(FAILED));
    println!("Every agent on this computer is recorded from now on.");
    Ok(())
}

fn keeper_command(program: &Path, place: &Place, options: &[String]) -> Command {
    let mut c = Command::new(program);
    c.arg("keep").args(options);
    if let Some(to) = place.given() {
        c.arg("--to").arg(to);
    }
    c.env_remove(KEY);
    c
}

/// What ends this shell, or the hook that called, does not end it.
fn own_session(c: &mut Command) {
    // SAFETY: the one call between the fork and the program is allowed there, and takes nothing.
    unsafe {
        c.pre_exec(|| match libc::setsid() {
            -1 => Err(std::io::Error::last_os_error()),
            _ => Ok(()),
        });
    }
}

/// Starts the keeper and waits until the recorder works, or says why it does not.
fn begin(mut c: Command, folder: &Path) -> Result<(), Fail> {
    let at = folder.join("ready");
    let _ = std::fs::remove_file(&at);
    let ready = UnixDatagram::bind(&at)?;
    ready.set_read_timeout(Some(Duration::from_millis(100)))?;
    let log = folder.join(LOG);
    let _ = std::fs::remove_file(&log);
    let out = agent_audit_core::store::create_private(&log)?;
    c.env("NOTIFY_SOCKET", &at)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(out.try_clone()?)
        .stderr(out);
    own_session(&mut c);
    let mut keeper = c.spawn()?;
    let began = Instant::now();
    let mut said = [0; 64];
    let works = loop {
        if matches!(ready.recv(&mut said), Ok(n) if said[..n].starts_with(b"READY=1")) {
            break true;
        }
        if keeper.try_wait()?.is_some() || began.elapsed() > READY {
            break false;
        }
    };
    let _ = std::fs::remove_file(&at);
    if works {
        return Ok(());
    }
    // SAFETY: the process is our own child, which was not waited for while it runs.
    if keeper.try_wait()?.is_none() {
        unsafe { libc::kill(keeper.id() as i32, libc::SIGTERM) };
        keeper.wait()?;
    }
    let log = std::fs::read_to_string(&log).unwrap_or_default();
    let why = log.lines().rfind(|l| !l.trim().is_empty());
    let why = why.unwrap_or("the recorder did not say why");
    Err(format!("agents are NOT recorded: {why}").into())
}

/// Runs `watch` and starts it again whenever it ends, as a service manager would. The same for what another build keeps
/// beside it.
pub fn keep(place: &Place, options: &[String], more: &dyn Beside) -> Result<ExitCode, Fail> {
    crate::platform::stop_when_asked();
    // The last to go when memory runs out, as in the service. Not every container allows it.
    let _ = std::fs::write("/proc/self/oom_score_adj", "-900");
    let program = std::env::current_exe()?;
    let beside = RefCell::new(more.keep(&program, place));
    let ended = keep_on(
        &program,
        place,
        options,
        std::env::var_os("NOTIFY_SOCKET").as_deref().map(Path::new),
        &|| {
            beside.borrow_mut().turn();
            crate::platform::asked_to_stop()
        },
    );
    beside.into_inner().end();
    ended
}

fn keep_on(
    program: &Path,
    place: &Place,
    options: &[String],
    waiting: Option<&Path>,
    asked_to_stop: &dyn Fn() -> bool,
) -> Result<ExitCode, Fail> {
    let mut wait = Duration::from_millis(250);
    let mut first = true;
    loop {
        let began = Instant::now();
        let mut c = Command::new(program);
        c.arg("watch").args(options);
        if let Some(to) = place.given() {
            c.arg("--to").arg(to);
        }
        if !first {
            c.env_remove("NOTIFY_SOCKET");
        }
        let mut child = c.stdin(Stdio::null()).spawn()?;
        let ended = loop {
            if asked_to_stop() {
                // SAFETY: the process is our own child and was not waited for yet, so the number is still its.
                unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
                child.wait()?;
                return Ok(ExitCode::SUCCESS);
            }
            if let Some(s) = child.try_wait()? {
                break s;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        // `start` takes its socket away once the recorder works. After that nothing ends the keeper but a stop.
        let waited = match waiting {
            Some(s) => s.exists(),
            None => began.elapsed() < NEVER_WORKED,
        };
        if std::mem::take(&mut first) && waited {
            return Ok(ExitCode::FAILURE);
        }
        eprintln!("The recorder ended ({ended}) and is started again.");
        if began.elapsed() > 2 * LONGEST_WAIT {
            wait = Duration::from_millis(250);
        }
        std::thread::sleep(wait);
        wait = (wait * 2).min(LONGEST_WAIT);
    }
}

/// The running keeper. Only an administrator can start a program that looks like it.
pub fn keeper() -> Option<u32> {
    keeper_of(&service::program_here(), 0)
}

/// Said by a recorder once it records. A process with the same number, such as one in a copy of this machine, started at
/// another time.
pub fn says_it_records(at: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let me = std::process::id();
    // The agent's hook reads it, with the rights of the agent.
    if let Some(folder) = at.parent().filter(|p| !p.exists()) {
        std::fs::create_dir_all(folder)?;
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::write(at, format!("{me} {}", began(me).unwrap_or_default()))?;
    std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o644))
}

/// Whether the recorder that said so is still there.
pub fn it_records(at: &Path, program: &Path, user: u32) -> bool {
    let said = std::fs::read_to_string(at).unwrap_or_default();
    let Some((pid, then)) = said.split_once(' ') else {
        return false;
    };
    pid.parse()
        .is_ok_and(|p| is(p, program, b"watch", user) && began(p).is_some_and(|b| b == then))
}

/// When a process started, in ticks since the computer did.
fn began(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split(' ').nth(20).map(str::to_owned)
}

fn keeper_of(program: &Path, user: u32) -> Option<u32> {
    running(program, b"keep", user)
}

fn running(program: &Path, command: &[u8], user: u32) -> Option<u32> {
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        if is(pid, program, command, user) {
            return Some(pid);
        }
    }
    None
}

fn is(pid: u32, program: &Path, command: &[u8], user: u32) -> bool {
    let at = Path::new("/proc").join(pid.to_string());
    let line = std::fs::read(at.join("cmdline")).unwrap_or_default();
    let mut words = line.split(|b| *b == 0);
    words.next() == Some(program.as_os_str().as_encoded_bytes())
        && words.next() == Some(command)
        && std::fs::metadata(at).is_ok_and(|m| m.uid() == user)
}

/// Stops the keeper and forgets the choices and the key. `false` when there was nothing.
pub fn stop(place: &Place) -> bool {
    let folder = place.recordings();
    let there = std::fs::remove_file(folder.join(FILE)).is_ok();
    send::forget_key(&folder);
    end(&keeper) || there
}

/// Ends the keeper, and waits for it. `false` when there is none.
fn end(keeper: &dyn Fn() -> Option<u32>) -> bool {
    let Some(pid) = keeper() else {
        return false;
    };
    // SAFETY: takes numbers only, and the number is the keeper's.
    unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    let began = Instant::now();
    while keeper() == Some(pid) && began.elapsed() < STOPPED {
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

/// Called by every hook: in a copy of a machine that was set up, the recorder does not run yet.
pub fn again(place: &Place) {
    again_within(place, None);
}

/// The same, for a hook that has to answer in time: what takes longer goes on without it.
pub fn again_within(place: &Place, most: Option<Duration>) {
    let folder = place.recordings();
    if is_admin() && !has_systemd() && Asked::read(&folder).is_some() && keeper().is_none() {
        try_again(&service::program_here(), &folder, most);
    }
}

/// Every hook would wait for one that fails, so it is not tried by each.
fn try_again(program: &Path, folder: &Path, most: Option<Duration>) {
    let failed = folder.join(FAILED);
    let lately = |t: SystemTime| t.elapsed().is_ok_and(|e| e < TRY_AGAIN);
    if safe::open(&failed)
        .and_then(|f| f.metadata()?.modified())
        .is_ok_and(lately)
    {
        return;
    }
    // What this prints would go to the agent as the answer of its hook.
    let mut start = Command::new(program);
    start
        .arg("start")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let works = match most {
        None => start.status().is_ok_and(|s| s.success()),
        Some(most) => {
            // An agent waits until nobody holds the error output of its hook, and may end all that the hook began.
            own_session(start.stderr(Stdio::null()));
            start.spawn().is_ok_and(|c| ends_well(c, most))
        }
    };
    if works {
        let _ = std::fs::remove_file(&failed);
    } else {
        let _ = std::fs::write(&failed, "");
    }
}

fn ends_well(mut child: std::process::Child, most: Duration) -> bool {
    let began = Instant::now();
    loop {
        match child.try_wait() {
            Ok(None) if began.elapsed() < most => std::thread::sleep(Duration::from_millis(50)),
            done => return matches!(done, Ok(Some(s)) if s.success()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with<'a>(all: &'a [(&str, &str)]) -> impl Fn(&str) -> Option<String> + 'a {
        |n| all.iter().find(|v| v.0 == n).map(|v| v.1.to_owned())
    }

    #[test]
    fn a_machine_is_named_after_where_it_is() {
        assert_eq!(name(&with(&[]), "build-1\n"), "build-1");
        assert_eq!(name(&with(&[]), "\n"), "A machine without a name");
        let web = [("CLAUDE_CODE_REMOTE", "true")];
        assert_eq!(name(&with(&web), "vm"), "Claude Code");
        let session = [web[0], ("CLAUDE_CODE_REMOTE_SESSION_ID", "cse_1")];
        assert_eq!(name(&with(&session), "vm"), "Claude Code cse_1");
        let ci = [
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_REPOSITORY", "a/b"),
            ("GITHUB_RUN_ID", "7"),
        ];
        assert_eq!(name(&with(&ci), "x"), "GitHub Actions a/b run 7");
        assert_eq!(
            name(&with(&[("CODESPACE_NAME", "fun")]), "x"),
            "Codespace fun"
        );
        assert_eq!(name(&with(&[]), &"x".repeat(300)).len(), 100);
    }

    #[test]
    fn what_is_thrown_away_is_told_from_what_stays() {
        assert!(short_lived(&with(&[]), false));
        assert!(!short_lived(&with(&[]), true));
        assert!(short_lived(&with(&[("CI", "true")]), true));
        let hosted = [("CI", "true"), ("RUNNER_ENVIRONMENT", "github-hosted")];
        assert!(short_lived(&with(&hosted), true));
        let own = [("CI", "true"), ("RUNNER_ENVIRONMENT", "self-hosted")];
        assert!(!short_lived(&with(&own), true));
    }

    #[test]
    fn the_machine_is_the_same_until_it_starts_again() {
        assert!(machine(false).len() > 20);
        assert_eq!(machine(false), machine(false));
        // One that stays is not another machine after a restart.
        assert!(has_systemd() || machine(true) == "lasting");
    }

    #[test]
    fn a_key_comes_from_a_file_and_looks_like_one() {
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("key");
        std::fs::write(&file, "lsenr_abc-_1\n").unwrap();
        assert_eq!(&**key(Some(&file)).unwrap().unwrap(), "lsenr_abc-_1");
        for bad in ["lsrec_abc", "lsenr_a\"b", ""] {
            std::fs::write(&file, bad).unwrap();
            let e = key(Some(&file)).unwrap_err().to_string();
            assert!(e.contains("starts with lsenr_"), "{e}");
        }
        assert!(key(Some(&d.path().join("none"))).is_err());
    }

    #[test]
    fn the_choices_are_kept() {
        let d = tempfile::tempdir().unwrap();
        assert!(Asked::read(d.path()).is_none());
        let asked = Asked {
            url: "https://x.test".into(),
            name: None,
            short_lived: Some(true),
            options: vec!["--days".into(), "3".into()],
            machine: "m".into(),
        };
        asked.write(d.path()).unwrap();
        asked.write(d.path()).unwrap();
        assert_eq!(Asked::read(d.path()), Some(asked));
    }

    /// A server that gives these answers, one after the other, and then says what it was asked.
    fn server(answers: &[(u16, &'static str)]) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let answers = answers.to_vec();
        let asked = std::thread::spawn(move || {
            let mut asked = vec![];
            for (code, body) in answers {
                let (mut c, _) = listener.accept().unwrap();
                let mut r = BufReader::new(c.try_clone().unwrap());
                let (mut first, mut size) = (String::new(), 0);
                r.read_line(&mut first).unwrap();
                loop {
                    let mut l = String::new();
                    r.read_line(&mut l).unwrap();
                    if let Some(n) = l.to_lowercase().strip_prefix("content-length:") {
                        size = n.trim().parse().unwrap();
                    }
                    if l.trim().is_empty() {
                        break;
                    }
                }
                let mut sent = vec![0; size];
                r.read_exact(&mut sent).unwrap();
                asked.push(format!("{first}{}", String::from_utf8(sent).unwrap()));
                write!(
                    c,
                    "HTTP/1.1 {code} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
            asked
        });
        (url, asked)
    }

    fn choice<'a>(url: &'a str, key: &'a Path) -> Choice<'a> {
        static AGENTS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let agents = &AGENTS;
        Choice {
            url: Some(url),
            key: Some(key),
            name: Some("vm".into()),
            short_lived: Some(true),
            agents: agents.get_or_init(|| vec!["x".into()]),
            ..Choice::default()
        }
    }

    #[test]
    fn a_machine_joins_once_and_a_copy_of_it_joins_again() {
        let d = tempfile::tempdir().unwrap();
        let key = d.path().join("key");
        std::fs::write(&key, "lsenr_a\n").unwrap();
        let (url, asked) = server(&[
            (201, r#"{"token":"lsrec_one"}"#),
            (200, "[]"),
            (201, r#"{"token":"lsrec_two"}"#),
            (401, "{}"),
            (201, r#"{"token":"lsrec_three"}"#),
        ]);
        let first = ready(d.path(), &choice(&url, &key)).unwrap();
        assert!(first.options.ends_with(&["--agent".into(), "x".into()]));
        // The same machine starts again, with nothing said.
        let again = Choice::default();
        assert_eq!(ready(d.path(), &again).unwrap(), first);
        // A copy, which is another machine.
        let copy = Asked {
            machine: "another".into(),
            ..first.clone()
        };
        copy.write(d.path()).unwrap();
        ready(d.path(), &again).unwrap();
        // One whose token was stopped joins again too.
        ready(d.path(), &again).unwrap();
        let asked = asked.join().unwrap();
        let join = |l: &&String| {
            l.starts_with("POST /v1/recorder/enrol ")
                && l.ends_with(r#"{"name":"vm","short_lived":true}"#)
        };
        assert_eq!(asked.iter().filter(join).count(), 3, "{asked:?}");
        // Without the server, a machine that joined records and sends later.
        assert!(ready(d.path(), &again).is_ok());
    }

    #[test]
    fn a_machine_that_cannot_join_says_why_and_keeps_no_choice() {
        for (answer, why) in [
            ((401, "{}"), "does not take this enrollment key"),
            ((404, ""), "does not take enrollment keys yet"),
            (
                (403, r#"{"type":"urn:locksmith:problem:plan-feature"}"#),
                "plan",
            ),
            ((403, "<html>Blocked</html>"), "a proxy"),
            ((201, "{}"), "no token came"),
            ((201, r#"{"token":"x"}"#), "is no token"),
        ] {
            let d = tempfile::tempdir().unwrap();
            let key = d.path().join("key");
            std::fs::write(&key, "lsenr_a").unwrap();
            let (url, asked) = server(&[answer]);
            let e = ready(d.path(), &choice(&url, &key)).unwrap_err();
            assert!(e.to_string().contains(why), "{e}");
            asked.join().unwrap();
            assert!(Asked::read(d.path()).is_none());
        }
        // Nobody answers, also when asked again.
        let d = tempfile::tempdir().unwrap();
        let key = d.path().join("key");
        std::fs::write(&key, "lsenr_a").unwrap();
        let (url, gone) = server(&[]);
        gone.join().unwrap();
        let e = ready(d.path(), &choice(&url, &key)).unwrap_err();
        assert!(e.to_string().contains("not joined: "), "{e}");
        assert!(Asked::read(d.path()).is_none());
        let d = tempfile::tempdir().unwrap();
        let e = ready(d.path(), &Choice::default()).unwrap_err();
        assert!(e.to_string().contains("say which server"), "{e}");
        let no_key = Choice {
            url: Some("https://x.test"),
            ..Choice::default()
        };
        let e = ready(d.path(), &no_key).unwrap_err();
        assert!(e.to_string().contains("needs an enrollment key"), "{e}");
    }

    /// A program that does this, in place of the recorder.
    fn program(d: &Path, does: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = d.join("program");
        std::fs::write(&p, format!("#!/bin/sh\n{does}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    #[test]
    fn it_waits_until_the_recorder_works_or_says_why_it_does_not() {
        let d = tempfile::tempdir().unwrap();
        let place = Place::new(d.path().to_str().map(String::from));
        let fails = program(d.path(), "echo the kernel says no >&2; exit 1");
        let e = begin(keeper_command(&fails, &place, &[]), d.path()).unwrap_err();
        let e = e.to_string();
        assert!(e.contains("NOT recorded: the kernel says no"), "{e}");
        // It is started from the root folder.
        let args = d.path().join("args");
        let works = program(
            d.path(),
            &format!(
                "echo \"$@\" >{}\nexec python3 -c 'import os, socket\n\
                 s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)\n\
                 s.sendto(b\"READY=1\", os.environ[\"NOTIFY_SOCKET\"])'",
                args.display()
            ),
        );
        let options = ["--days".to_owned(), "3".to_owned()];
        begin(keeper_command(&works, &place, &options), d.path()).unwrap();
        let args = std::fs::read_to_string(args).unwrap();
        assert_eq!(
            args.trim(),
            format!("keep --days 3 --to {}", d.path().display())
        );
        assert!(!d.path().join("ready").exists());
    }

    #[test]
    fn a_recorder_that_ends_is_started_again_but_not_one_that_never_worked() {
        let d = tempfile::tempdir().unwrap();
        let place = Place::new(d.path().to_str().map(String::from));
        let ran = d.path().join("ran");
        let runs = || {
            std::fs::read_to_string(&ran)
                .unwrap_or_default()
                .lines()
                .count()
        };
        let once = program(d.path(), &format!("echo x >>{}; exit 1", ran.display()));
        let code = keep_on(&once, &place, &[], None, &|| false).unwrap();
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::FAILURE));
        assert_eq!(runs(), 1);
        // Nobody waits any more for this one, so it worked.
        let gone = d.path().join("ready");
        let code = keep_on(&once, &place, &[], Some(&gone), &|| runs() >= 3).unwrap();
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
        assert!(runs() >= 3);
    }

    #[test]
    fn the_keeper_is_found_by_its_program_and_user_and_ended() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("keep"), "sleep 60 & wait").unwrap();
        // SAFETY: takes nothing and only returns a number.
        let me = unsafe { libc::geteuid() };
        let program = d.path().join("recorder");
        assert_eq!(keeper_of(&program, me), None);
        assert!(!end(&|| keeper_of(&program, me)));
        let mut child = Command::new("/bin/sh")
            .arg0(&program)
            .arg("keep")
            .current_dir(d.path())
            .spawn()
            .unwrap();
        let began = Instant::now();
        while keeper_of(&program, me).is_none() && began.elapsed() < READY {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(keeper_of(&program, me), Some(child.id()));
        assert_eq!(keeper_of(&program, me + 1), None, "another user's");
        // An ended program that nobody waited for has no command line.
        assert!(end(&|| keeper_of(&program, me)));
        assert!(!child.wait().unwrap().success());
    }

    #[test]
    fn a_hook_starts_nothing_where_nothing_was_set_up() {
        let d = tempfile::tempdir().unwrap();
        again(&Place::new(d.path().to_str().map(String::from)));
        assert!(!d.path().join(FAILED).exists());
    }

    #[test]
    fn a_hook_does_not_try_again_right_after_it_failed() {
        let d = tempfile::tempdir().unwrap();
        let (ran, failed) = (d.path().join("ran"), d.path().join(FAILED));
        let runs = || std::fs::read_to_string(&ran).unwrap_or_default();
        let fails = program(d.path(), &format!("echo $1 >>{}; exit 1", ran.display()));
        try_again(&fails, d.path(), None);
        try_again(&fails, d.path(), None);
        assert_eq!(runs(), "start\n");
        // Later it does, and forgets the failure once it worked.
        let old = SystemTime::now() - 2 * TRY_AGAIN;
        let file = std::fs::File::options().write(true).open(&failed).unwrap();
        file.set_modified(old).unwrap();
        let works = program(d.path(), &format!("echo $1 >>{}", ran.display()));
        try_again(&works, d.path(), None);
        assert_eq!(runs(), "start\nstart\n");
        assert!(!failed.exists());
    }

    #[test]
    fn a_hook_that_has_to_answer_in_time_does_not_wait_for_a_slow_start() {
        let d = tempfile::tempdir().unwrap();
        let (done, failed) = (d.path().join("done"), d.path().join(FAILED));
        let slow = program(d.path(), &format!("sleep 1; touch {}", done.display()));
        try_again(&slow, d.path(), Some(Duration::from_millis(100)));
        // The next hooks do not begin a second one, and the first goes on.
        assert!(!done.exists() && failed.exists());
        let began = Instant::now();
        while !done.exists() && began.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(done.exists());
        std::fs::remove_file(&failed).unwrap();
        let works = program(d.path(), "exit 0");
        try_again(&works, d.path(), Some(Duration::from_secs(30)));
        assert!(!failed.exists());
    }

    #[test]
    fn only_the_recorder_that_said_so_records() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("run/recording");
        // SAFETY: takes nothing.
        let user = unsafe { libc::getuid() };
        // Looks like a recorder that has only begun, or that fails again and again.
        let mut c = Command::new("sleep");
        let mut child = c.arg0("/opt/recorder").arg("60").spawn().unwrap();
        let program = Path::new("/opt/recorder");
        let records = || it_records(&at, program, user);
        assert!(!records());
        says_it_records(&at).unwrap();
        assert!(!records(), "another process said it");
        let when = began(child.id()).unwrap();
        std::fs::write(&at, format!("{} {when}", child.id())).unwrap();
        assert!(!records(), "it does not watch");
        child.kill().unwrap();
        child.wait().unwrap();

        // `sh -c` with the word of a recorder in the place where its command is.
        let mut c = Command::new("sh");
        let script = d.path().join("watch");
        std::fs::write(&script, "sleep 60; true").unwrap();
        c.arg0("/opt/recorder").arg("watch").current_dir(d.path());
        let mut child = c.spawn().unwrap();
        let began_at = Instant::now();
        while !is(child.id(), program, b"watch", user) && began_at.elapsed().as_secs() < 10 {
            std::thread::sleep(Duration::from_millis(10));
        }
        let when = began(child.id()).unwrap();
        assert!(!records(), "the one before said it");
        std::fs::write(&at, format!("{} {when}0", child.id())).unwrap();
        assert!(!records(), "one that had this number before said it");
        std::fs::write(&at, format!("{} {when}", child.id())).unwrap();
        assert!(records());
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!records(), "it ended");
    }
}
