//! `smith ssh`: log in to servers with keys this machine does not have.
//!
//! OpenSSH asks an agent socket to sign its login. While the command runs, `smith` is that socket: it passes one login
//! at a time to the gateway, with the server's own proof of which session it is for, and passes the signature back
//! (`POST /v1/ssh/sign`). The gateway holds the key and decides. The session itself runs straight from here to the
//! server.
//!
//! OpenSSH is told about the servers in a config file that lives as long as the command. It pins each server's key, so
//! an unknown server is refused before anything is signed.

use crate::Fail;
use clap::{Args, Subcommand};
use ls_connector::{SshServer, State};
use ls_core::ExitCode;

#[derive(Subcommand)]
pub enum SshCmd {
    /// List the servers this agent may log in to.
    List,
    /// Log in to a server, or run one command on it.
    ///
    /// Uses this machine's `ssh`, and your own SSH config for the rest (a jump host, for example). Needs
    /// `smith login --agent` and a grant on the server's key.
    Connect(ConnectArgs),
    /// Run a command on this machine whose `ssh`, `scp`, `sftp`, Git and rsync can log in to those servers.
    ///
    /// A server is reached by its host, or by its name from `smith ssh list`.
    Run(RunArgs),
}

#[derive(Args)]
pub struct ConnectArgs {
    /// The server: its name or id from `smith ssh list`, its host, or `user@host`.
    server: String,
    /// Command to run on the server, after `--`. Without one, a shell opens.
    #[arg(last = true)]
    cmd: Vec<String>,
}

#[derive(Args)]
pub struct RunArgs {
    /// Command to run here, after `--`.
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

fn fail(msg: &str) -> Fail {
    Fail(ExitCode::Failure, msg.to_owned())
}

/// The id the console shows, or the internal one.
fn id(s: &SshServer) -> &str {
    s.public_id.as_deref().unwrap_or(&s.secret_id)
}

fn list(json: bool, st: &State, servers: &[SshServer]) {
    let red = st.redactor();
    if json {
        let doc = serde_json::json!({ "servers": servers });
        println!("{}", ls_connector::redact_str(&red, &doc.to_string()));
        return;
    }
    if servers.is_empty() {
        println!("no servers");
    }
    for s in servers {
        let line = format!(
            "{}  {}  project={}  environment={}  {}@{}  port={}",
            id(s),
            s.name,
            s.project.as_deref().unwrap_or("-"),
            s.environment.as_deref().unwrap_or("-"),
            s.user,
            s.host,
            s.port
        );
        println!("{}", ls_connector::redact_str(&red, &line));
    }
}

/// The server `wanted` names: by id, then by the key's name, then by its address.
fn find(servers: Vec<SshServer>, wanted: &str) -> Result<SshServer, Fail> {
    let by: [&dyn Fn(&SshServer) -> bool; 4] = [
        &|s| s.public_id.as_deref() == Some(wanted) || s.secret_id.eq_ignore_ascii_case(wanted),
        &|s| s.name == wanted,
        &|s| s.host.eq_ignore_ascii_case(wanted),
        &|s| {
            wanted
                .rsplit_once('@')
                .is_some_and(|(user, host)| s.user == user && s.host.eq_ignore_ascii_case(host))
        },
    ];
    for same in by {
        let mut found: Vec<usize> = (0..servers.len()).filter(|i| same(&servers[*i])).collect();
        match (found.pop(), found.is_empty()) {
            (None, _) => {}
            (Some(i), true) => return Ok(servers.into_iter().nth(i).expect("an index of it")),
            (Some(_), false) => {
                return Err(Fail(
                    ExitCode::Usage,
                    "more than one server has this name or address: pass its id from `smith ssh list`"
                        .to_owned(),
                ));
            }
        }
    }
    Err(fail(
        "this agent cannot log in to that server: `smith ssh list` lists the servers it may use",
    ))
}

pub fn run(json: bool, c: SshCmd) -> Result<ExitCode, Fail> {
    if cfg!(windows) && !matches!(c, SshCmd::List) {
        return Err(fail("`smith ssh` does not log in from Windows yet"));
    }
    let st = State::load_fresh()?;
    let servers = ls_connector::ssh_servers(&st)?;
    match c {
        SshCmd::List => {
            list(json, &st, &servers);
            Ok(ExitCode::Ok)
        }
        #[cfg(unix)]
        SshCmd::Connect(a) => login::connect(find(servers, a.server.trim())?, a.cmd),
        #[cfg(unix)]
        SshCmd::Run(a) if servers.is_empty() => Err(fail(&format!(
            "this agent has no server to log in to, so {} was not run: an owner or admin adds servers and gives \
             access to them in the console",
            a.cmd[0]
        ))),
        #[cfg(unix)]
        SshCmd::Run(a) => login::run(servers, a.cmd),
        #[cfg(not(unix))]
        _ => Err(fail("`smith ssh` does not log in from Windows yet")),
    }
}

#[cfg(unix)]
mod login {
    use super::fail;
    use crate::Fail;
    use crate::gcp_cmd::Folder;
    use ls_connector::{SshLogin, SshServer, State};
    use ls_core::ExitCode;
    use ls_platform::fs::PrivateFile;
    use ls_platform::proc::{Peer, ProcId};
    use ls_ssh::PublicKey;
    use ls_ssh::agent::{self, MAX_MESSAGE, Request, SessionBind};
    use ls_ssh::login::LoginRequest;
    use std::collections::{BTreeMap, BTreeSet};
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    /// The programs that take a config file as `-F`. Each gets a stand-in, first on the command's `PATH`.
    const PROGRAMS: [&str; 3] = ["ssh", "scp", "sftp"];
    /// The longest socket path every Unix takes (macOS: 104 bytes with the ending NUL).
    const MAX_SOCKET_PATH: usize = 103;

    struct Server {
        saved: SshServer,
        host_key: PublicKey,
        key: PublicKey,
    }

    impl Server {
        fn new(saved: SshServer) -> Result<Self, Fail> {
            let key = |line: &str| {
                PublicKey::parse(line)
                    .map_err(|_| fail("the gateway's list of servers has a key this smith cannot read; update smith"))
            };
            Ok(Self {
                host_key: key(&saved.host_key)?,
                key: key(&saved.public_key)?,
                saved,
            })
        }

        /// Its key's name, where that can stand for a host.
        fn alias(&self) -> Option<&str> {
            let name = self.saved.name.as_str();
            let plain = name.starts_with(|c: char| c.is_ascii_alphanumeric())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            plain.then_some(name)
        }
    }

    /// The agent socket: which keys there are, and what is asked of the gateway.
    struct Socket {
        servers: Vec<Server>,
        /// The command, once it has started.
        child: OnceLock<ProcId>,
    }

    impl Socket {
        /// Whether the command, or a process it started, holds the other end.
        fn is_ours(&self, stream: &UnixStream) -> bool {
            // The command can ask before `spawn` has returned here.
            for _ in 0..100 {
                if self.child.get().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let Some(child) = self.child.get() else {
                return false;
            };
            Peer::of(stream).is_ok_and(|p| ls_platform::proc::descends_from(p.id, &[*child]))
        }

        fn serve(&self, mut stream: UnixStream) {
            if !self.is_ours(&stream) {
                return;
            }
            let mut bound = None;
            while let Some(message) = read_message(&mut stream) {
                let answer = match Request::parse(&message) {
                    Ok(Request::List) => {
                        // One key can be saved for several servers; `ssh` needs it once.
                        let mut seen = BTreeSet::new();
                        agent::identities(
                            self.servers
                                .iter()
                                .filter(|s| seen.insert(s.key.blob()))
                                .map(|s| (&s.key, s.saved.name.as_str())),
                        )
                    }
                    // One connection is one login: a second server on it is a forwarded one.
                    Ok(Request::Bind(b)) if bound.is_none() && !b.forwarding => {
                        bound = Some(b);
                        agent::success()
                    }
                    Ok(Request::Bind(_)) => return,
                    Ok(Request::Sign { key, data }) => {
                        match self.sign(bound.as_ref(), &key, &data) {
                            Ok(signature) => agent::signed(&signature),
                            Err(why) => {
                                eprintln!("smith: {why}");
                                agent::failure()
                            }
                        }
                    }
                    Ok(Request::Other) | Err(_) => agent::failure(),
                };
                if stream.write_all(&answer).is_err() {
                    return;
                }
            }
        }

        fn sign(
            &self,
            bound: Option<&SessionBind>,
            key: &[u8],
            data: &[u8],
        ) -> Result<Vec<u8>, String> {
            let Ok(login) = LoginRequest::parse(data) else {
                return Err("nothing was signed: these keys only log in to servers".to_owned());
            };
            let Some(bound) = bound else {
                return Err(
                    "nothing was signed: this ssh does not say which server it reached; OpenSSH 8.9 or newer does"
                        .to_owned(),
                );
            };
            let mut there = self
                .servers
                .iter()
                .filter(|s| s.key.blob() == key && s.host_key.blob() == bound.host_key)
                .peekable();
            // For a user nobody saved the gateway gives the refusal, and records it.
            let first = there.peek().copied();
            let Some(server) = there.find(|s| s.saved.user == login.user).or(first) else {
                return Err(
                    "nothing was signed: the key is not for the server ssh reached".to_owned(),
                );
            };
            // Read again each time: `smith login --agent` renews the agent's own token in the meantime.
            let st = State::load_fresh().map_err(|e| e.message)?;
            let login = SshLogin {
                secret_id: &server.saved.secret_id,
                host_key: &bound.host_key,
                session_id: &bound.session_id,
                host_signature: &bound.signature,
                data,
            };
            ls_connector::ssh_sign(&st, &login).map_err(|e| e.message)
        }
    }

    /// A message without its length. `None` ends the connection.
    fn read_message(stream: &mut UnixStream) -> Option<Vec<u8>> {
        let mut len = [0; 4];
        stream.read_exact(&mut len).ok()?;
        let len = usize::try_from(u32::from_be_bytes(len)).ok()?;
        if len == 0 || len > MAX_MESSAGE {
            return None;
        }
        let mut message = vec![0; len];
        stream.read_exact(&mut message).ok()?;
        Some(message)
    }

    /// `path` as a word of an OpenSSH config, where `%` starts a token.
    fn quoted(path: &Path, tokens: bool) -> Result<String, Fail> {
        let text = path
            .to_str()
            .filter(|p| !p.contains(['"', '\\', '\n']))
            .ok_or_else(|| {
                fail("the folder Locksmith uses has a character in its path that ssh cannot take")
            })?;
        Ok(if tokens {
            format!("\"{}\"", text.replace('%', "%%"))
        } else {
            format!("\"{text}\"")
        })
    }

    fn write(path: &Path, text: &str) -> Result<(), Fail> {
        PrivateFile::new()
            .create_new(true)
            .open(path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(|_| fail("cannot write ssh's config file"))
    }

    /// Writes the config file and what it points to. OpenSSH takes the first value it finds for each setting, so these
    /// come before the user's own.
    fn configure(dir: &Path, servers: &[Server]) -> Result<PathBuf, Fail> {
        let known = dir.join("known_hosts");
        let mut pins = BTreeSet::new();
        let mut hosts = BTreeSet::new();
        for s in servers {
            let host = s.saved.host.to_ascii_lowercase();
            pins.insert(format!("{host} {}\n", s.host_key));
            hosts.insert(host);
        }
        write(&known, &pins.into_iter().collect::<String>())?;

        let mut names: BTreeMap<&str, u32> = BTreeMap::new();
        for s in servers {
            *names.entry(s.saved.name.as_str()).or_default() += 1;
        }
        let mut text = String::new();
        for (n, s) in servers.iter().enumerate() {
            let key = dir.join(format!("{n}.pub"));
            write(&key, &format!("{}\n", s.key))?;
            let host = s.saved.host.to_ascii_lowercase();
            let settings = format!(
                "  HostKeyAlias {host}\n  User {}\n  Port {}\n  IdentityFile {}\n",
                s.saved.user,
                s.saved.port,
                quoted(&key, true)?
            );
            // A name two servers share, or that is another's host, names neither.
            if let Some(name) = s
                .alias()
                .filter(|n| names.get(n) == Some(&1) && !hosts.contains(&n.to_ascii_lowercase()))
            {
                text.push_str(&format!("Host {name}\n  HostName {host}\n{settings}"));
            }
            text.push_str(&format!("Host {host}\n{settings}"));
        }
        let all: Vec<&str> = (hosts.iter().map(String::as_str))
            .chain(servers.iter().filter_map(Server::alias))
            .collect();
        text.push_str(&format!(
            "Host {}\n  IdentityAgent {}\n  IdentitiesOnly yes\n  UserKnownHostsFile {}\n  \
             GlobalKnownHostsFile /dev/null\n  KnownHostsCommand none\n  StrictHostKeyChecking yes\n  \
             UpdateHostKeys no\n  ForwardAgent no\n  AddKeysToAgent no\n  PreferredAuthentications publickey\n  \
             ControlMaster no\n  ControlPath none\n",
            all.join(" "),
            quoted(&dir.join("agent"), true)?,
            quoted(&known, true)?,
        ));
        // `-F` leaves out both of the usual files.
        text.push_str("Host *\n");
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            let own = PathBuf::from(home).join(".ssh/config");
            if own.is_file() {
                text.push_str(&format!("  Include {}\n", quoted(&own, false)?));
            }
        }
        if Path::new("/etc/ssh/ssh_config").is_file() {
            text.push_str("  Include /etc/ssh/ssh_config\n");
        }
        let config = dir.join("config");
        write(&config, &text)?;
        Ok(config)
    }

    /// Where the command would find `name`.
    fn on_path(name: &str) -> Option<PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|d| d.join(name))
            .find(|p| p.is_absolute() && p.is_file())
    }

    /// `path` as one word of a shell command.
    fn shell_word(path: &Path) -> String {
        format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
    }

    fn no_ssh() -> Fail {
        fail(
            "OpenSSH is not on this machine's PATH: install it (`ssh -V` shows its version) and try again",
        )
    }

    pub fn connect(server: SshServer, cmd: Vec<String>) -> Result<ExitCode, Fail> {
        let ssh = on_path("ssh").ok_or_else(no_ssh)?;
        let host = server.host.to_ascii_lowercase();
        with_socket(vec![server], |_, config| {
            let mut c = Command::new(&ssh);
            c.arg("-F").arg(config).arg(&host);
            if !cmd.is_empty() {
                c.arg("--").args(&cmd);
            }
            Ok(c)
        })
    }

    pub fn run(servers: Vec<SshServer>, cmd: Vec<String>) -> Result<ExitCode, Fail> {
        on_path("ssh").ok_or_else(no_ssh)?;
        with_socket(servers, |dir, config| {
            let bin = dir.join("bin");
            std::fs::create_dir(&bin).map_err(|_| fail("cannot make a private folder for ssh"))?;
            for name in PROGRAMS {
                if let Some(real) = on_path(name) {
                    let stand_in = bin.join(name);
                    let text = format!(
                        "#!/bin/sh\nexec {} -F {} \"$@\"\n",
                        shell_word(&real),
                        shell_word(config)
                    );
                    write(&stand_in, &text)?;
                    ls_platform::fs::set_executable(&stand_in)
                        .map_err(|_| fail("cannot make a private folder for ssh"))?;
                }
            }
            let before = std::env::var_os("PATH").unwrap_or_default();
            let path = std::iter::once(bin.clone()).chain(std::env::split_paths(&before));
            let path = std::env::join_paths(path).map_err(|_| {
                fail("the folder Locksmith uses cannot be on PATH: its path has a colon")
            })?;
            let mut c = Command::new(&cmd[0]);
            c.args(&cmd[1..])
                .env("PATH", path)
                // Over a `core.sshCommand` of the user's, which would not know these servers.
                .env("GIT_SSH_COMMAND", shell_word(&bin.join("ssh")));
            Ok(c)
        })
    }

    /// Runs the command `make` builds from the folder and the config file, with the socket open for as long as it runs.
    fn with_socket(
        servers: Vec<SshServer>,
        make: impl FnOnce(&Path, &Path) -> Result<Command, Fail>,
    ) -> Result<ExitCode, Fail> {
        let servers = servers
            .into_iter()
            .map(Server::new)
            .collect::<Result<Vec<_>, _>>()?;
        let folder =
            Folder::new("ssh").map_err(|_| fail("cannot make a private folder for ssh"))?;
        let path = folder.path().join("agent");
        if path.as_os_str().len() > MAX_SOCKET_PATH {
            return Err(fail(
                "the path of the folder Locksmith uses is too long for a socket: set LOCKSMITH_HOME to a shorter one",
            ));
        }
        let config = configure(folder.path(), &servers)?;
        let listener =
            UnixListener::bind(&path).map_err(|_| fail("cannot open a socket for ssh"))?;
        let socket = Arc::new(Socket {
            servers,
            child: OnceLock::new(),
        });
        let mut cmd = make(folder.path(), &config)?;

        let accepting = socket.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let socket = accepting.clone();
                std::thread::spawn(move || socket.serve(stream));
            }
        });
        let code = match cmd.spawn() {
            Ok(mut child) => {
                if let Ok(id) = ls_platform::proc::id_of(child.id()) {
                    let _ = socket.child.set(id);
                }
                crate::run_cmd::forward_signals(child.id(), false, None);
                child.wait().map_or(1, crate::run_cmd::exit_code)
            }
            Err(e) => {
                eprintln!("smith: cannot run {}: {e}", cmd.get_program().display());
                if e.kind() == std::io::ErrorKind::NotFound {
                    127
                } else {
                    126
                }
            }
        };
        drop(folder);
        std::process::exit(code); // the command's code; not an ExitCode variant
    }
}
