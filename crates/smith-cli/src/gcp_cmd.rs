//! `smith gcp run -- <cmd>`: Google Cloud credentials for tools that cannot send their calls through `smith relay`.
//!
//! The gateway hands out a short-lived access token of the bound service account (`POST /v1/gcp/credentials`). Google's
//! client libraries, and Terraform through them, ask a metadata server for a token when they find no key, so this
//! command answers as one on a loopback port for as long as the command runs. `gcloud` reads a token file instead. No
//! key exists, and the file is removed when the command ends.
//!
//! The token is visible to the command for its lifetime. It is given to that command and the processes it starts and to
//! nobody else: every connection's owner is read from the kernel, and a request must look like one from a Google library
//! (`Metadata-Flavor: Google`, a loopback `Host`), which a web page cannot send.

use crate::Fail;
use clap::{Args, Subcommand};
use ls_connector::{GoogleToken, State};
use ls_core::ExitCode;
use ls_platform::fs::{PrivateFile, ensure_private_dir};
use ls_platform::proc::ProcId;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[derive(Subcommand)]
pub enum GcpCmd {
    /// Run a command with short-lived Google Cloud credentials from the gateway.
    ///
    /// Google's client libraries, Terraform and gcloud find the credentials by themselves. They are visible to the
    /// command, and end within the hour. Needs `smith login --agent`, a grant that allows delegation and a binding that
    /// hands credentials out.
    Run(RunArgs),
}

#[derive(Args)]
pub struct RunArgs {
    /// Name or id of the cloud role (needed when the agent can use more than one).
    #[arg(long)]
    secret_id: Option<String>,
    /// How long each token lasts, in seconds (900-3600; the gateway clamps it to the grant). A new one is fetched
    /// before it ends.
    #[arg(long)]
    duration_secs: Option<u32>,
    /// Google Cloud project to report to the command (default: the service account's).
    #[arg(long)]
    project: Option<String>,
    /// Command to run, after `--`.
    #[arg(last = true, required = true)]
    cmd: Vec<String>,
}

/// A token is replaced when it has this left. Google's libraries ask again a few minutes before the end.
const RENEW_BEFORE_SECS: u64 = 300;
/// After a refusal the gateway is not asked again for this long, and longer after each further one, up to five times.
const RETRY_AFTER_SECS: u64 = 60;
/// Longest request line or header, and most headers, read from the command.
const MAX_LINE: u64 = 8 * 1024;
const MAX_HEADERS: usize = 64;
const SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const ROOT: &str = "/computeMetadata/v1/";

/// Credentials the command would use instead of the gateway's.
const OTHER_CREDENTIALS: [&str; 9] = [
    "GOOGLE_APPLICATION_CREDENTIALS",
    // Terraform's provider reads the next three, and its `gcs` backend the fourth.
    "GOOGLE_CREDENTIALS",
    "GOOGLE_CLOUD_KEYFILE_JSON",
    "GCLOUD_KEYFILE_JSON",
    "GOOGLE_BACKEND_CREDENTIALS",
    "GOOGLE_OAUTH_ACCESS_TOKEN",
    "CLOUDSDK_AUTH_ACCESS_TOKEN",
    "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
    "GCE_METADATA_ROOT",
];

fn fail(msg: &str) -> Fail {
    Fail(ExitCode::Failure, msg.to_owned())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The token in use and where new ones come from.
struct Tokens {
    /// A new token, or what to tell the user.
    fetch: Box<dyn Fn() -> Result<GoogleToken, String> + Send + Sync>,
    current: Mutex<Current>,
    /// `gcloud`'s token file.
    file: PathBuf,
}

struct Current {
    token: GoogleToken,
    /// Seconds before its end at which the token is replaced.
    renew_before: u64,
    /// Since the last token: when the gateway gave no new one, how often in a row, and why.
    refused: Option<(u64, u32, String)>,
}

impl Current {
    fn new(token: GoogleToken) -> Self {
        // A grant can allow less than the usual lifetime: such a token is used for most of it too.
        let lifetime = token.expires_at.saturating_sub(now());
        Self {
            token,
            renew_before: RENEW_BEFORE_SECS.min(lifetime / 3),
            refused: None,
        }
    }

    fn left(&self) -> u64 {
        self.token.expires_at.saturating_sub(now())
    }

    fn due(&self) -> bool {
        self.left() <= self.renew_before
            && self.refused.as_ref().is_none_or(|(at, times, _)| {
                now().saturating_sub(*at) >= RETRY_AFTER_SECS * u64::from((*times).min(5))
            })
    }
}

impl Tokens {
    /// The token and the seconds it has left, renewed first when it is about to end. `None` when it ended and the
    /// gateway gives no other.
    fn get(&self) -> Option<(Zeroizing<String>, u64)> {
        let mut c = self.current.lock().unwrap_or_else(|e| e.into_inner());
        if c.due() {
            match (self.fetch)() {
                Ok(token) => {
                    *c = Current::new(token);
                    // A gcloud that finds the old file still works until that token ends.
                    let _ = write_token(&self.file, &c.token);
                }
                Err(why) => {
                    let (times, said) =
                        c.refused.take().map_or((0, None), |(_, n, w)| (n, Some(w)));
                    if said.as_ref() != Some(&why) {
                        eprintln!("smith: no new Google Cloud credentials: {why}");
                    }
                    c.refused = Some((now(), times + 1, why));
                }
            }
        }
        let left = c.left();
        (left > 0).then(|| (Zeroizing::new(c.token.access_token.to_string()), left))
    }
}

/// Written beside the file and moved over it, so a reader never sees half a token.
fn write_token(file: &Path, token: &GoogleToken) -> std::io::Result<()> {
    let next = file.with_extension("new");
    let mut f = PrivateFile::new().truncate(true).open(&next)?;
    f.write_all(token.access_token.as_bytes())?;
    drop(f);
    std::fs::rename(&next, file)
}

/// A folder for the files one command needs, gone when the command ends.
pub(crate) struct Folder(PathBuf);

impl Folder {
    pub(crate) fn new(name: &str) -> std::io::Result<Self> {
        let dir = ls_core::config_dir().join(format!("{name}-{}", std::process::id()));
        // Left behind by a killed run that had the same process id.
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir)?;
        Ok(Self(dir))
    }

    #[cfg(unix)]
    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What the metadata server says about the account.
struct Account {
    email: String,
    project: Option<String>,
}

/// `reports@acme-prod.iam.gserviceaccount.com` is in `acme-prod`; an account Google made does not say.
fn project_of(email: &str) -> Option<String> {
    let (_, domain) = email.split_once('@')?;
    domain
        .strip_suffix(".iam.gserviceaccount.com")
        .map(str::to_owned)
}

struct Answer {
    status: &'static str,
    kind: &'static str,
    body: Zeroizing<String>,
}

fn answer(status: &'static str, kind: &'static str, body: impl Into<String>) -> Answer {
    Answer {
        status,
        kind,
        body: Zeroizing::new(body.into()),
    }
}

const OK: &str = "200 OK";
const TEXT: &str = "application/text";
const JSON: &str = "application/json";

/// What `target` gets, as [Google's metadata server](https://cloud.google.com/compute/docs/metadata/predefined-metadata-keys)
/// says it, for the parts its libraries read.
fn respond(target: &str, account: &Account, tokens: &Tokens) -> Answer {
    let missing = || answer("404 Not Found", TEXT, "");
    let (path, _query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/" {
        return answer(OK, TEXT, "computeMetadata/\n");
    }
    let Some(path) = path.strip_prefix(ROOT) else {
        return missing();
    };
    let email = &account.email;
    match path {
        "" => return answer(OK, TEXT, "instance/\nproject/\n"),
        "project/project-id" => {
            return account
                .project
                .as_ref()
                .map_or_else(missing, |p| answer(OK, TEXT, p.as_str()));
        }
        "universe/universe-domain" | "universe/universe_domain" => {
            return answer(OK, TEXT, "googleapis.com");
        }
        "instance/service-accounts" | "instance/service-accounts/" => {
            return answer(OK, TEXT, format!("default/\n{email}/\n"));
        }
        _ => {}
    }
    let Some((_, what)) = path
        .strip_prefix("instance/service-accounts/")
        .map(|rest| rest.split_once('/').unwrap_or((rest, "")))
        .filter(|(who, _)| *who == "default" || who == email)
    else {
        return missing();
    };
    match what {
        "" => {
            let about =
                serde_json::json!({ "aliases": ["default"], "email": email, "scopes": [SCOPE] });
            answer(OK, JSON, about.to_string())
        }
        "email" => answer(OK, TEXT, email.as_str()),
        "scopes" => answer(OK, TEXT, format!("{SCOPE}\n")),
        "token" => match tokens.get() {
            Some((token, left)) => {
                // The connector lets through only a token that needs no escaping.
                let body = Zeroizing::new(format!(
                    r#"{{"access_token":"{}","expires_in":{left},"token_type":"Bearer"}}"#,
                    token.as_str()
                ));
                Answer {
                    status: OK,
                    kind: JSON,
                    body,
                }
            }
            None => answer("503 Service Unavailable", TEXT, ""),
        },
        // An identity token would need another call to Google; the gateway hands none out.
        _ => missing(),
    }
}

/// The parts of a request that decide whether it is answered.
struct Request {
    method: String,
    target: String,
    flavor: bool,
    forwarded: bool,
    host: String,
}

fn read_request(stream: &TcpStream) -> Option<Request> {
    let mut r = BufReader::new(stream);
    let mut line = || {
        let mut l = String::new();
        (&mut r).take(MAX_LINE).read_line(&mut l).ok()?;
        l.ends_with('\n').then(|| l.trim_end().to_owned())
    };
    let first = line()?;
    let mut words = first.split(' ');
    let mut req = Request {
        method: words.next()?.to_owned(),
        target: words.next()?.to_owned(),
        flavor: false,
        forwarded: false,
        host: String::new(),
    };
    for _ in 0..MAX_HEADERS {
        let l = line()?;
        if l.is_empty() {
            return Some(req);
        }
        let (name, value) = l.split_once(':')?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "metadata-flavor" => req.flavor = value.eq_ignore_ascii_case("google"),
            "x-forwarded-for" => req.forwarded = true,
            "host" => req.host = value.to_owned(),
            _ => {}
        }
    }
    None
}

/// The server's fixed parts, shared by its connections.
struct Server {
    addr: SocketAddr,
    account: Account,
    tokens: Tokens,
    /// The command, once it has started.
    child: OnceLock<ProcId>,
}

impl Server {
    /// Whether the command, or a process it started, holds the other end.
    fn is_ours(&self, stream: &TcpStream) -> bool {
        let Ok(peer) = stream.peer_addr() else {
            return false;
        };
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
        ls_platform::net::tcp_peer_owners(peer, self.addr).is_ok_and(|owners| {
            owners
                .iter()
                .all(|p| ls_platform::proc::descends_from(*p, &[*child]))
        })
    }

    fn serve(&self, stream: &TcpStream) {
        let wait = Some(Duration::from_secs(10));
        let _ = stream.set_read_timeout(wait);
        let _ = stream.set_write_timeout(wait);
        let Some(req) = read_request(stream) else {
            return;
        };
        let port = self.addr.port();
        let local =
            req.host == format!("127.0.0.1:{port}") || req.host == format!("localhost:{port}");
        let a = if !req.flavor || req.forwarded || !local || !self.is_ours(stream) {
            answer("403 Forbidden", TEXT, "")
        } else if req.method != "GET" && req.method != "HEAD" {
            answer("405 Method Not Allowed", TEXT, "")
        } else {
            respond(&req.target, &self.account, &self.tokens)
        };
        let head = format!(
            "HTTP/1.1 {}\r\nMetadata-Flavor: Google\r\nServer: Metadata Server for VM\r\nContent-Type: {}\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            a.status,
            a.kind,
            a.body.len()
        );
        let mut out = stream;
        let _ = out.write_all(head.as_bytes());
        if req.method != "HEAD" {
            let _ = out.write_all(a.body.as_bytes());
        }
    }
}

/// `NO_PROXY` with the loopback address, so a proxy never carries the request for a token.
pub(crate) fn no_proxy(current: Option<&str>) -> String {
    match current.map(str::trim).filter(|v| !v.is_empty()) {
        Some(v) => format!("{v},127.0.0.1"),
        None => "127.0.0.1".to_owned(),
    }
}

/// The credentials file `gcloud auth application-default login` writes. Google's libraries look at it before they ask a
/// metadata server.
fn default_login() -> Option<PathBuf> {
    let set = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
    let dir = set("CLOUDSDK_CONFIG").map(PathBuf::from).or_else(|| {
        set("APPDATA")
            .map(|d| PathBuf::from(d).join("gcloud"))
            .or_else(|| set("HOME").map(|h| PathBuf::from(h).join(".config/gcloud")))
    })?;
    let file = dir.join("application_default_credentials.json");
    file.is_file().then_some(file)
}

pub fn run(c: GcpCmd) -> Result<ExitCode, Fail> {
    let GcpCmd::Run(a) = c;
    if cfg!(windows) {
        return Err(fail("`smith gcp run` does not work on Windows yet"));
    }
    let st = State::load_fresh()?;
    let secret_id = (a.secret_id.as_deref())
        .map(|wanted| crate::connector::delegated_key(&st, wanted.trim()))
        .transpose()?;
    let token = ls_connector::gcp_credentials(&st, secret_id.as_deref(), a.duration_secs)?;
    if let Some(file) = default_login() {
        eprintln!(
            "smith: warning: Google's libraries use {} before these credentials; run \
             `gcloud auth application-default revoke` to stop that",
            file.display()
        );
    }

    let folder =
        Folder::new("gcp").map_err(|_| fail("cannot make a private folder for the token"))?;
    let file = folder.0.join("token");
    write_token(&file, &token).map_err(|_| fail("cannot write the token file"))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|_| fail("cannot listen on the loopback address"))?;
    let addr = listener
        .local_addr()
        .map_err(|_| fail("cannot listen on the loopback address"))?;
    let email = token.service_account.clone();
    let project = a.project.or_else(|| project_of(&email));
    let duration = a.duration_secs;
    let server = Arc::new(Server {
        addr,
        account: Account { email, project },
        tokens: Tokens {
            // Read again each time: `smith login --agent` renews the agent's own token in the meantime.
            fetch: Box::new(move || {
                let st = State::load_fresh().map_err(|e| e.message)?;
                ls_connector::gcp_credentials(&st, secret_id.as_deref(), duration)
                    .map_err(|e| e.message)
            }),
            current: Mutex::new(Current::new(token)),
            file: file.clone(),
        },
        child: OnceLock::new(),
    });

    let mut cmd = std::process::Command::new(&a.cmd[0]);
    cmd.args(&a.cmd[1..]);
    for k in OTHER_CREDENTIALS {
        cmd.env_remove(k);
    }
    let at = addr.to_string();
    // Go and Java read the first; Python and Node look for a server at the second, and Node only when told to.
    cmd.env("GCE_METADATA_HOST", &at)
        .env("GCE_METADATA_IP", &at)
        .env("METADATA_SERVER_DETECTION", "assume-present")
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", &file);
    for k in ["NO_PROXY", "no_proxy"] {
        cmd.env(k, no_proxy(std::env::var(k).ok().as_deref()));
    }

    let accepting = server.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let server = accepting.clone();
            std::thread::spawn(move || server.serve(&stream));
        }
    });
    let code = match cmd.spawn() {
        Ok(mut child) => {
            if let Ok(id) = ls_platform::proc::id_of(child.id()) {
                let _ = server.child.set(id);
            }
            crate::run_cmd::forward_signals(child.id(), false, None);
            // gcloud reads the file on its own, so it is renewed without being asked, for as long as the command runs:
            // after a sleep or an outage the next try can work again.
            let renewing = server.clone();
            std::thread::spawn(move || {
                loop {
                    let _ = renewing.tokens.get();
                    std::thread::sleep(Duration::from_secs(30));
                }
            });
            child.wait().map_or(1, crate::run_cmd::exit_code)
        }
        Err(e) => {
            eprintln!("smith: cannot run {}: {e}", a.cmd[0]);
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
