//! `smith run`, `smith env-template`.
//! Secret values go only into the child's environment: never argv, never disk.

use crate::input::{self, Opts};
use crate::vault_cmds::{fail, unlock};
use crate::{Fail, binding};
use clap::Args;
use ls_core::ExitCode;
use ls_redact::{Redactor, Secret};
#[cfg(unix)]
use portable_pty::{CommandBuilder, PtySize, native_pty_system};
#[cfg(unix)]
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM, SIGWINCH};
#[cfg(unix)]
use std::ffi::OsStr;
use std::ffi::OsString;
#[cfg(unix)]
use std::io::{IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::process::{Command, Stdio};
#[cfg(unix)]
use std::sync::{Arc, Mutex};

const EXPLAIN: &str = "\
smith run: what this protects, and what it does not

Injected secrets live in the child's environment. That means:
  - the child process can read every injected value;
  - any other process of the same OS user can read them too (for example via
    /proc/<pid>/environ or `ps eww`), unless OS containment is added;
  - anything the child writes to stdout/stderr is redacted (plain, base64, hex,
    URL- and JSON-escaped forms), but the child can still send the values over the
    network or write them to files, and redaction cannot stop that.

Do not inject secrets into an AI agent (claude, cursor-agent, codex, ...). The
agent's own tools (e.g. a Bash tool running `echo $KEY`) return output to the
model before smith sees it, so redaction cannot protect the model's context.
Run your app and tests with smith run; give agents delegated access instead.

Only keys listed in .locksmith.toml (or --only) are injected, and LOCKSMITH_*
variables are never passed on.

With --server the values come from a Locksmith server to a CI job or a server, which signs in
with its platform's identity and no stored secret. The same applies there: everything that runs
inside the command can read them. An AI agent in the same job has the same access as the job, so
run it in a job of its own. With --files the values are in files instead, removed at the end.

For stronger isolation, let Locksmith use the credential for the agent instead of
handing it over:
  smith git    delegated git operations
  smith http   delegated HTTP calls with the credential attached: keys under
               [http.keys] in .locksmith.toml reach the child as opaque lsk_
               tokens plus base-URL variables pointing at the local relay
  smith db     delegated database access
  smith run --aws <profile>
               delegated AWS access: the child gets dummy keys and AWS_ENDPOINT_URL
               pointing at a local relay that checks [aws.policy] and signs with the real
               keys. Contained fallback for tools that ignore the endpoint: `smith aws creds
               --contained` (15-minute STS credentials visible to that process).
";

#[derive(Args)]
pub struct RunArgs {
    #[arg(short, long)]
    project: Option<String>,
    #[arg(short, long)]
    env: Option<String>,
    /// Inject only these keys (comma-separated), instead of the binding's list.
    #[arg(long, value_delimiter = ',')]
    only: Vec<String>,
    /// Inject all keys of the environment without asking (when there is no binding).
    #[arg(long)]
    yes: bool,
    /// Explain the security model of `run` and exit.
    #[arg(long)]
    explain: bool,
    /// Give the command dummy AWS credentials for this `[aws.profiles.<name>]`; Locksmith
    /// signs its AWS calls with the real ones (M7).
    #[arg(long, value_name = "PROFILE")]
    aws: Option<String>,
    #[command(flatten)]
    server: crate::run_server::ServerArgs,
    /// Command to run, after `--`.
    #[arg(last = true, required_unless_present = "explain")]
    cmd: Vec<String>,
}

#[derive(Args)]
pub struct TemplateArgs {
    /// List the keys of this project in the vault, instead of the binding's.
    #[arg(short, long)]
    project: Option<String>,
    /// List the keys of this environment in the vault, instead of the binding's.
    #[arg(short, long)]
    env: Option<String>,
}

/// Said on stderr when a binding lists no keys: without it a command just runs with nothing set.
const NO_KEYS: &str = "smith: note: .locksmith.toml lists no `keys`, so no secret is injected; \
                       add the key names there, or use --only";

pub fn env_template(o: &Opts, a: TemplateArgs) -> Result<ExitCode, Fail> {
    // `-p` and `-e` select from the vault; without them the binding says which keys.
    let b = if a.project.is_some() || a.env.is_some() {
        None
    } else {
        binding::bound()?
    };
    let keys: Vec<String> = match b {
        Some((b, _)) => {
            if b.keys.is_empty() {
                eprintln!("{NO_KEYS}");
            }
            b.keys
        }
        None => {
            let (p, e) = (a.project.as_deref(), a.env.as_deref());
            let items = unlock(o)?
                .list_secrets(
                    Some(p.unwrap_or("default")),
                    Some(e.unwrap_or("development")),
                )
                .map_err(fail)?;
            items.into_iter().map(|m| m.name).collect()
        }
    };
    if o.json {
        println!("{}", serde_json::json!({ "keys": keys }));
    } else {
        for k in keys {
            println!("{k}=");
        }
    }
    Ok(ExitCode::Ok)
}

pub fn run(o: &Opts, a: RunArgs) -> Result<ExitCode, Fail> {
    if a.explain {
        print!("{EXPLAIN}");
        return Ok(ExitCode::Ok);
    }
    if !cfg!(unix) {
        // Refused before anything is unlocked: no child spawning with injected secrets, and no
        // stdio passing to the daemon, exist off Unix yet (x1 task 2.1 is compile-only).
        return Err(Fail(
            ExitCode::Failure,
            "smith run is not supported on this OS yet".into(),
        ));
    }
    if a.server.server {
        let job = crate::run_server::Job {
            project: a.project,
            env: a.env,
            only: a.only,
            cmd: a.cmd,
        };
        return crate::run_server::run(a.server, job);
    }
    let b = binding::bound()?;
    if let Some((b, _)) = &b
        && b.keys.is_empty()
        && b.http.keys.is_empty()
        && a.only.is_empty()
        && a.aws.is_none()
    {
        eprintln!("{NO_KEYS}");
    }
    if crate::session::in_session() {
        let keys = a.only;
        return crate::session::run_via_daemon(
            a.project,
            a.env,
            keys,
            a.yes,
            a.cmd,
            a.aws.map(|p| (p, false)),
        );
    }
    // Only the direct path holds secret values in this process. The daemon path must stay
    // dumpable: on Linux a non-dumpable process hides /proc/<pid>/exe, so the daemon could
    // not attest it.
    if a.aws.is_some() || b.as_ref().is_some_and(|(b, _)| !b.http.keys.is_empty()) {
        return crate::session::run_leased(
            o,
            a.project,
            a.env,
            a.only,
            a.yes,
            a.cmd,
            a.aws.map(|p| (p, false)),
        );
    }
    let _ = ls_platform::disable_core_dumps();
    let bind = b.as_ref().map(|(b, _)| b);
    let project = a
        .project
        .or_else(|| bind?.project.clone())
        .unwrap_or("default".into());
    let env = a
        .env
        .or_else(|| bind?.env.clone())
        .unwrap_or("development".into());

    let v = unlock(o)?;
    if let Some((_, bytes)) = &b {
        let mut all = Vec::new();
        for m in v.list_secrets(None, None).map_err(fail)? {
            let val = v
                .get_secret(&m.project, &m.environment, &m.name)
                .map_err(fail)?;
            all.push(Secret::new(m.name, val.expose()));
        }
        refuse_value_in_binding(bytes, &Redactor::new(&all))?;
    }

    let keys: Vec<String> = if !a.only.is_empty() {
        a.only
    } else if let Some(b) = bind {
        b.keys.clone()
    } else {
        let all: Vec<String> = v
            .list_secrets(Some(&project), Some(&env))
            .map_err(fail)?
            .into_iter()
            .map(|m| m.name)
            .collect();
        let ok = a.yes
            || input::tty_line(&format!(
                "No {} here: inject all {} key(s) of {project}/{env}? [y/N] ",
                binding::FILE,
                all.len()
            ))
            .is_some_and(|s| s.eq_ignore_ascii_case("y"));
        if !ok {
            return Err(Fail(
                ExitCode::Blocked,
                "not confirmed; add a binding (`smith init --binding-only`), use --only, or --yes"
                    .into(),
            ));
        }
        all
    };
    let mut vars: Vec<(OsString, Vec<u8>)> = Vec::new();
    let mut secrets = Vec::new();
    for k in &keys {
        let val = v.get_secret(&project, &env, k).map_err(fail)?;
        crate::audit_cmds::record(&v, "ACCESS", format!("{project}/{env}/{k}"), "run")?;
        secrets.push(Secret::new(k.clone(), val.expose()));
        vars.push((k.into(), val.expose().to_vec()));
    }
    drop(v);
    let code = exec(&a.cmd, &vars, &Redactor::new(&secrets));
    std::process::exit(code); // child's code; not an ExitCode variant
}

/// Refuse a `.locksmith.toml` that holds a value: it lists names only, and is committed.
pub(crate) fn refuse_value_in_binding(bytes: &[u8], values: &Redactor) -> Result<(), Fail> {
    let Some(line) = binding::secret_line(bytes, values) else {
        return Ok(());
    };
    let at = if line == 0 {
        "spanning several lines".into()
    } else {
        format!("on line {line}")
    };
    Err(Fail(
        ExitCode::Blocked,
        format!(
            "{} contains a stored secret value {at}; remove it (bindings hold key names only)",
            binding::FILE
        ),
    ))
}

/// Shell-style exit code of a finished child: its code, or 128 + signal on Unix.
pub(crate) fn exit_code(st: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
    }
    #[cfg(not(unix))]
    st.code().unwrap_or(1)
}

/// Off Unix `run` refuses before unlocking (see [`run`]); this is never reached there.
#[cfg(not(unix))]
pub(crate) fn exec(cmd: &[String], vars: &[(OsString, Vec<u8>)], r: &Redactor) -> i32 {
    let _ = (cmd, vars, r);
    126
}

#[cfg(unix)]
fn spawn_fail(prog: &str, e: &dyn std::fmt::Display, missing: bool) -> i32 {
    eprintln!("smith: cannot run {prog}: {e}");
    if missing { 127 } else { 126 }
}

/// The variables that are for `smith` alone, credentials among them (`LOCKSMITH_API_KEY`): no command gets them.
pub(crate) fn own_vars() -> Vec<OsString> {
    std::env::vars_os()
        .map(|(k, _)| k)
        .filter(|k| k.as_encoded_bytes().starts_with(b"LOCKSMITH_"))
        .collect()
}

#[cfg(unix)]
pub(crate) fn exec(cmd: &[String], vars: &[(OsString, Vec<u8>)], r: &Redactor) -> i32 {
    let stale = own_vars();
    if std::io::stdout().is_terminal() {
        pty(cmd, vars, &stale, r)
    } else {
        pipe(cmd, vars, &stale, r)
    }
}

#[cfg(unix)]
fn pipe(cmd: &[String], vars: &[(OsString, Vec<u8>)], stale: &[OsString], r: &Redactor) -> i32 {
    let mut c = Command::new(&cmd[0]);
    c.args(&cmd[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    stale.iter().for_each(|k| {
        c.env_remove(k);
    });
    vars.iter().for_each(|(k, v)| {
        c.env(k, OsStr::from_bytes(v));
    });
    let mut child = match c.spawn() {
        Ok(c) => c,
        Err(e) => return spawn_fail(&cmd[0], &e, e.kind() == std::io::ErrorKind::NotFound),
    };
    forward_signals(child.id(), false, None);
    let (so, se) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    std::thread::scope(|s| {
        s.spawn(|| ls_redact::relay(so, std::io::stdout(), r));
        ls_redact::relay(se, std::io::stderr(), r);
    });
    child.wait().map_or(1, exit_code)
}

#[cfg(unix)]
fn pty(cmd: &[String], vars: &[(OsString, Vec<u8>)], stale: &[OsString], r: &Redactor) -> i32 {
    let size = |(rows, cols)| PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    };
    let pair = match native_pty_system().openpty(size(ls_platform::term_size().unwrap_or((24, 80))))
    {
        Ok(p) => p,
        Err(e) => return spawn_fail(&cmd[0], &format!("no pty: {e}"), false),
    };
    let mut b = CommandBuilder::new(&cmd[0]);
    b.args(&cmd[1..]);
    stale.iter().for_each(|k| b.env_remove(k));
    vars.iter()
        .for_each(|(k, v)| b.env(k, OsStr::from_bytes(v)));
    if let Ok(d) = std::env::current_dir() {
        b.cwd(d);
    }
    let mut child = match pair.slave.spawn_command(b) {
        Ok(c) => c,
        Err(e) => return spawn_fail(&cmd[0], &e, e.to_string().contains("No such file")),
    };
    drop(pair.slave); // otherwise the reader never sees EOF
    let (Ok(reader), Ok(mut writer)) = (pair.master.try_clone_reader(), pair.master.take_writer())
    else {
        return spawn_fail(&cmd[0], &"pty io", false);
    };
    let master = Arc::new(Mutex::new(pair.master));
    // Raw mode is restored by Drop on every path out of this function.
    let tty_in = std::io::stdin().is_terminal();
    let raw = tty_in
        .then(ls_platform::RawMode::enable)
        .and_then(Result::ok);
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = std::io::stdin().read(&mut buf) {
            if writer
                .write_all(&buf[..n])
                .and_then(|_| writer.flush())
                .is_err()
            {
                return;
            }
        }
        if !tty_in {
            let _ = writer.write_all(&[4]); // EOF to the child's line discipline
        }
    });
    let m = master.clone();
    forward_signals(
        child.process_id().unwrap_or(0),
        true,
        Some(Box::new(move || {
            if let (Some(sz), Ok(m)) = (ls_platform::term_size(), m.lock()) {
                let _ = m.resize(size(sz));
            }
        })),
    );
    ls_redact::relay(reader, std::io::stdout(), r);
    let st = child.wait();
    drop(raw);
    match st {
        Ok(st) => match st.signal() {
            Some(n) => 128 + signal_number(n),
            None => st.exit_code() as i32,
        },
        Err(_) => 1,
    }
}

// shortcut: portable-pty reports a killed child only by strsignal() text; common signals mapped.
#[cfg(unix)]
fn signal_number(name: &str) -> i32 {
    [
        ("Hangup", 1),
        ("Interrupt", 2),
        ("Quit", 3),
        ("Illegal", 4),
        ("Abort", 6),
        ("Killed", 9),
        ("Segmentation", 11),
        ("Broken", 13),
        ("Alarm", 14),
        ("Terminated", 15),
    ]
    .iter()
    .find(|(p, _)| name.starts_with(p))
    .map_or(1, |(_, n)| *n)
}

/// SIGWINCH resizes the pty; in PTY mode SIGINT is forwarded too (raw mode turns terminal ^C
/// into a byte). In pipe mode the child shares our terminal and gets ^C itself, so SIGINT is swallowed.
/// Off Unix: nothing to forward (a console Ctrl-C already reaches the whole process group).
#[cfg(not(unix))]
pub(crate) fn forward_signals(pid: u32, pty: bool, resize: Option<Box<dyn Fn() + Send>>) {
    let _ = (pid, pty, resize);
}

#[cfg(unix)]
pub(crate) fn forward_signals(pid: u32, pty: bool, resize: Option<Box<dyn Fn() + Send>>) {
    let Ok(mut sigs) = signal_hook::iterator::Signals::new([SIGINT, SIGTERM, SIGHUP, SIGWINCH])
    else {
        return;
    };
    std::thread::spawn(move || {
        for s in sigs.forever() {
            match s {
                SIGWINCH => resize.iter().for_each(|f| f()),
                SIGINT if !pty => {}
                s if pid != 0 => ls_platform::kill(pid, s),
                _ => {}
            }
        }
    });
}
