//! The server that recordings are sent to, and the token for it.

use super::*;

/// Where recordings are sent.
#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub url: String,
    /// Recordings from this moment on, as their names begin.
    pub(super) since: String,
    pub(super) file: PathBuf,
}

impl Server {
    /// `None` when there is none, or this person may not know.
    pub fn read(folder: &Path) -> Option<Self> {
        Self::read_from(folder.join(FILE))
    }

    fn read_from(file: PathBuf) -> Option<Self> {
        let text = std::fs::read_to_string(&file).ok()?;
        let (url, since) = text.lines().next()?.strip_prefix("# ")?.split_once(' ')?;
        Some(Self {
            url: url.into(),
            since: since.into(),
            file,
        })
    }

    pub(super) fn write(folder: &Path, url: &str, token: &str) -> Result<Self, Fail> {
        Self::write_to(folder.join(FILE), url, token)
    }

    fn write_to(file: PathBuf, url: &str, token: &str) -> Result<Self, Fail> {
        let since = name_now();
        let _ = std::fs::remove_file(&file);
        agent_audit_core::store::create_private(&file)?.write_all(
            // The token is wiped from memory after each use. Twice: what
            // stands before a server may use `Authorization` for itself.
            Zeroizing::new(format!(
                "# {url} {since}\nheader = \"Authorization: Bearer {token}\"\n\
                 header = \"X-Locksmith-Authorization: Bearer {token}\"\n"
            ))
            .as_bytes(),
        )?;
        Ok(Self {
            url: url.into(),
            since,
            file,
        })
    }

    /// The same with only the recordings that start from now on. The workspace's plan does not take them now, and what an
    /// agent does in that time stays on this computer, also when the plan takes them again.
    pub(super) fn starting_now(&self) -> Result<Self, Fail> {
        let text = Zeroizing::new(std::fs::read_to_string(&self.file)?);
        let (_, settings) = text.split_once('\n').ok_or("its settings are gone")?;
        let since = name_now();
        let new = Zeroizing::new(format!("# {} {since}\n{settings}", self.url));
        let beside = self.file.with_extension("new");
        let _ = std::fs::remove_file(&beside);
        agent_audit_core::store::create_private(&beside)?.write_all(new.as_bytes())?;
        std::fs::rename(&beside, &self.file)?;
        Ok(Self {
            since,
            ..self.clone()
        })
    }

    /// Whether the server still takes this computer's token.
    #[cfg(target_os = "linux")]
    pub fn known(&self) -> Result<bool, Fail> {
        match self.ask("?from=9", None)? {
            (200, _) => Ok(true),
            (401, _) => Ok(false),
            (code, said) => Err(refused(code, &said).into()),
        }
    }

    /// One request about recordings: the status and the answer.
    pub(super) fn ask(&self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
        self.call(&format!("recordings{path}"), body)
    }

    fn call(&self, path: &str, body: Option<&[u8]>) -> Result<(u16, String), Fail> {
        let program = if cfg!(windows) {
            PathBuf::from(std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into()))
                .join(r"System32\curl.exe")
        } else {
            "/usr/bin/curl".into()
        };
        let mut c = Command::new(&program);
        // `-q` first: no settings of the person.
        c.args(["-q", "-sS", "--proto", "=https,http", "--max-time", "60"])
            .args(["-w", "\n%{http_code}", "-K"])
            .arg(&self.file)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(b) = body {
            // What stands before a server may refuse a body that comes without its hash.
            let hash = format!(
                "x-amz-content-sha256: {}",
                agent_audit_core::store::sha256(b)
            );
            c.args([
                "-H",
                &hash,
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
            ])
            .stdin(Stdio::piped());
            if b.starts_with(&GZIP) {
                c.args(["-H", "Content-Encoding: gzip"]);
            }
        }
        let mut child = c
            .arg(format!("{}/v1/recorder/{path}", self.url))
            .spawn()
            .map_err(|e| format!("{}: {e}", program.display()))?;
        if let (Some(b), Some(mut to)) = (body, child.stdin.take()) {
            // A server that answers early closes it; what it answered says more than this error.
            let _ = to.write_all(b);
        }
        let mut out = child.wait_with_output()?;
        // The answer to `enrol` is this computer's token.
        let answer = Zeroizing::new(std::mem::take(&mut out.stdout));
        if !out.status.success() {
            let said = String::from_utf8_lossy(&out.stderr);
            return Err(match said.trim() {
                "" => format!("curl ended early ({})", out.status).into(),
                s => s.into(),
            });
        }
        let text = String::from_utf8_lossy(&answer);
        let (answer, code) = text.rsplit_once('\n').ok_or("no answer")?;
        Ok((code.parse()?, answer.to_owned()))
    }
}

/// How the name of a recording that starts now begins.
pub(super) fn name_now() -> String {
    let now = OffsetDateTime::now_utc();
    let (d, h) = (now.date(), now.time());
    format!("{d}T{:02}{:02}{:02}", h.hour(), h.minute(), h.second())
}

/// As the server names them. What begins with a letter would be sent for ever, whatever the day.
pub fn good_name(name: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    name.len() <= 150 && name.bytes().all(good) && name.starts_with(|c: char| c.is_ascii_digit())
}

pub(super) fn good_url(url: &str) -> bool {
    let plain = url
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-_~:/[]".contains(&b));
    let here = ["http://127.0.0.1:", "http://localhost:"];
    plain && (url.starts_with("https://") || here.iter().any(|h| url.starts_with(h)))
}

/// The server's address as it is kept.
pub fn server_url(url: &str) -> Result<String, Fail> {
    let url = url.trim_end_matches('/');
    if !good_url(url) {
        return Err("the address of the server starts with https://".into());
    }
    Ok(url.into())
}

pub fn good_token(token: &str, begins: &str) -> bool {
    let good = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    token.starts_with(begins) && token.bytes().all(good)
}

#[cfg(target_os = "linux")]
pub fn keep_key(folder: &Path, url: &str, key: &str) -> Result<(), Fail> {
    Server::write_to(folder.join(KEY_FILE), url, key).map(drop)
}

#[cfg(target_os = "linux")]
pub fn has_key(folder: &Path, url: &str) -> bool {
    Server::read_from(folder.join(KEY_FILE)).is_some_and(|s| s.url == url)
}

#[cfg(target_os = "linux")]
pub fn forget_key(folder: &Path) {
    let _ = std::fs::remove_file(folder.join(KEY_FILE));
}

/// This machine joins with the kept key, and keeps the token it gets. The network of a machine that just started may not be
/// there yet, so that is tried again.
#[cfg(target_os = "linux")]
pub fn enrol(folder: &Path, url: &str, name: &str, short_lived: bool) -> Result<(), Fail> {
    let key = Server::read_from(folder.join(KEY_FILE)).ok_or("there is no enrollment key")?;
    let body = serde_json::json!({ "name": name, "short_lived": short_lived }).to_string();
    let mut tries = 0;
    let (code, answer) = loop {
        match key.call("enrol", Some(body.as_bytes())) {
            Ok(a) => break a,
            Err(e) if tries == 3 => return Err(format!("not joined: {e}").into()),
            Err(_) => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(300 * tries));
            }
        }
    };
    let answer = Zeroizing::new(answer);
    if code != 201 {
        let why = match code {
            401 => "the server does not take this enrollment key (any more)".into(),
            404 => "this server does not take enrollment keys yet".into(),
            _ => refused(code, &answer),
        };
        return Err(format!("not joined: {why}").into());
    }
    #[derive(serde::Deserialize)]
    struct New<'a> {
        token: &'a str,
    }
    let new: New<'_> = serde_json::from_str(&answer).map_err(|_| "not joined: no token came")?;
    if !good_token(new.token, TOKEN) {
        return Err("not joined: what came is no token".into());
    }
    Server::write(folder, url, new.token).map(drop)
}

/// The server's word for a plan without recordings (`Kind::PlanFeature` of the API). Another 403, such as one of a proxy,
/// says nothing about the plan, and then everything is sent later.
pub(super) fn no_plan(code: u16, answer: &str) -> bool {
    code == 403 && answer.contains("plan-feature")
}

/// Whether this answer is about the one request and not about all of them, and not Locksmith's own: what stands between
/// this computer and the server, such as a company's proxy that looks into what is sent, did not let it through.
pub(super) fn on_the_way(code: u16, answer: &str) -> bool {
    code == 403 && !answer.contains("urn:locksmith:problem:") && !no_plan(code, answer)
}

/// Why the server did not take it.
pub(super) fn refused(code: u16, answer: &str) -> String {
    match code {
        401 => "the server does not know this computer (any more): connect it again".into(),
        403 if no_plan(code, answer) => "the workspace's plan does not include recordings".into(),
        403 if on_the_way(code, answer) => {
            "it did not get through (403), and the answer is not Locksmith's: a proxy or \
             security program between this computer and the server may stop it"
                .into()
        }
        _ => format!("the server answered {code}"),
    }
}

/// What `status` says of recordings with a part that does not get through.
pub(super) fn held(many: usize) -> String {
    let are = if many == 1 {
        "recording is"
    } else {
        "recordings are"
    };
    format!(
        "{many} {are} not complete on the server: {}",
        refused(403, "")
    )
}

/// `from` is a file with the token in its first line, for a program that connects this computer. Without it a person is
/// asked. Never an argument: every program of the computer can read those.
pub fn connect(place: &Place, url: &str, from: Option<&Path>) -> Result<(), Fail> {
    if !is_admin() {
        return Err("this needs administrator rights".into());
    }
    let url = &*server_url(url)?;
    let mut token = Zeroizing::new(String::with_capacity(512));
    if let Some(f) = from {
        // A buffer of one byte, so no copy of the token stays in memory.
        BufReader::with_capacity(1, std::fs::File::open(f)?)
            .take(500)
            .read_line(&mut token)?;
    } else {
        eprintln!("Paste the token of this computer, then press Enter:");
        std::io::stdin().lock().take(500).read_line(&mut token)?;
    }
    let token = token.trim();
    if !good_token(token, TOKEN) {
        return Err(format!("a computer's token starts with {TOKEN}").into());
    }
    let folder = place.prepare()?;
    let before = std::fs::read(folder.join(FILE)).ok().map(Zeroizing::new);
    let server = Server::write(&folder, url, token)?;
    let answer = server.ask("?from=9", None);
    let bad = match answer {
        Ok((200, _)) => None,
        Ok((code, said)) => Some(refused(code, &said)),
        Err(e) => Some(e.to_string()),
    };
    if let Some(why) = bad {
        // As it was.
        match before {
            Some(b) => std::fs::write(folder.join(FILE), b)?,
            None => std::fs::remove_file(folder.join(FILE))?,
        }
        return Err(format!("not connected: {why}").into());
    }
    service::network(true)?;
    println!(
        "Of the recordings that start from now on, the parts in which an agent read a secret, or sent one or may have, are also kept at {url}."
    );
    Ok(())
}

pub fn disconnect(place: &Place) -> Result<(), Fail> {
    if !is_admin() {
        return Err("this needs administrator rights".into());
    }
    std::fs::remove_file(place.recordings().join(FILE)).map_err(|_| "it is not connected")?;
    service::network(false)?;
    println!("Recordings stay on this computer from now on. What was sent is still on the server.");
    Ok(())
}
