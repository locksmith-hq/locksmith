//! Agent Audit on this computer. The recorder comes with the app, beside it, and needs an administrator: the system asks
//! for the password, never this app. Without it the app works as before and says that this computer is not recorded.
//!
//! The computer's token is made only after the administrator said yes, and goes to the recorder through a pipe that only
//! this user can open: it is on no command line, in no file and never in the window.

use super::guard;
use crate::api;
use crate::error::{Kind, Result, err};
use crate::session::{Session, View};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Manager, Runtime, State};
use zeroize::{Zeroize, Zeroizing};

const PROGRAM: &str = "locksmith-agent-audit";
const WHY_ON: &str = "Locksmith wants to record what agents do on this computer.";
/// Records without a server. On Linux the recorder then has no network at all.
const ONLY_HERE: [&str; 2] = ["install", "--disconnect"];
/// Turns on the guard as well, with the same password.
const BLOCK: &str = "--block";
const MAC: bool = cfg!(target_os = "macos");
/// Tells macOS about an app that was put somewhere by a program.
const REGISTER: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

/// What the recorder is while the app is closed, when the user chose that (`open.rs`).
const PAUSED: &str = "paused";

/// What the window learns of the recorder on this computer.
#[derive(Serialize, Debug, PartialEq)]
pub struct Here {
    /// `off`, `on`, `needs_access` (macOS waits for the user to allow it) or `not_running`.
    state: String,
    /// Whether the installed recorder is the one this app came with.
    current: bool,
    /// Whether the installed recorder is about to put the new one in place by itself.
    renewing: bool,
    /// The computer's id at the server, when this app turned it on.
    id: Option<String>,
    /// Whether its recordings also go to a server, this workspace's or another. None when the recorder cannot say.
    sends: Option<bool>,
    /// Whether secret files are kept from agents. None where that cannot be done.
    blocks: Option<guard::Blocks>,
}

/// What `status --json` of the recorder says.
#[derive(Deserialize)]
struct Status {
    state: String,
    current: bool,
    #[serde(default)]
    renewing: bool,
    program: PathBuf,
}

/// Which computer of which workspace this is, kept so it can be told from the others and turned off. Not secret.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
struct Kept {
    server: Option<String>,
    workspace: Option<String>,
    id: String,
    /// When it was connected, as the names of recordings begin. What is older is only on this computer.
    #[serde(default)]
    since: Option<String>,
    /// It was turned off here. What it recorded before is still shown.
    #[serde(default)]
    off: bool,
}

impl Kept {
    /// Whether it is of the workspace shown.
    fn of(&self, view: &View) -> bool {
        self.server == view.server && self.workspace == view.workspace
    }
}

/// This computer in the workspace shown.
pub struct This {
    pub id: String,
    pub since: Option<String>,
    /// It is no longer connected.
    pub off: bool,
}

/// What this computer is, or was, in the workspace shown, when this app turned it on.
pub fn this_one<R: Runtime>(app: &AppHandle<R>, session: &Session) -> Result<Option<This>> {
    let view = session.view()?;
    Ok(read(&kept_in(app)?).filter(|k| k.of(&view)).map(|k| This {
        id: k.id,
        since: k.since,
        off: k.off,
    }))
}

/// A computer the server just made.
#[derive(Deserialize)]
struct Added {
    id: String,
    token: String,
}

/// How the recorder is here; `null` when this build came without one.
#[tauri::command]
pub async fn recorder_here<R: Runtime>(
    app: AppHandle<R>,
    session: State<'_, Arc<Session>>,
) -> Result<Option<Here>> {
    super::follow::start(&app);
    let (session, kept) = (session.inner().clone(), kept_in(&app)?);
    crate::blocking(move || {
        let Some(program) = shipped() else {
            return Ok(None);
        };
        let mut s = status(&program)?;
        if s.state == PAUSED {
            // The user had quit the app, and the system starts the recorder now that it is open.
            super::open::start();
            settle(&program);
            settle(&program);
            s = status(&program)?;
        }
        if s.state == PAUSED {
            s.state = "not_running".into();
        }
        let view = session.view()?;
        Ok(Some(Here {
            sends: super::local::sends(),
            blocks: guard::read(&program),
            state: s.state,
            current: s.current,
            renewing: s.renewing,
            id: read(&kept).filter(|k| !k.off && k.of(&view)).map(|k| k.id),
        }))
    })
    .await
}

/// By how many minutes this computer tells the recorder late what happens; 0 when it is on time. `null` when the recorder
/// cannot say.
#[tauri::command]
pub async fn recorder_late() -> Result<Option<u64>> {
    crate::blocking(|| Ok(super::local::late())).await
}

/// Installs the recorder. It connects it to the workspace shown, as the computer `name`; without a name it records for this
/// computer only: nothing is made at the server, and one that was connected before no longer is.
///
/// `block`: secret files are kept from agents too. When that cannot be done the computer is still recorded, and the answer
/// says why not.
#[tauri::command]
pub async fn recorder_here_on<R: Runtime>(
    app: AppHandle<R>,
    session: State<'_, Arc<Session>>,
    name: Option<String>,
    block: bool,
) -> Result<Option<String>> {
    let (session, file) = (session.inner().clone(), kept_in(&app)?);
    crate::blocking(move || {
        let program = shipped().ok_or_else(not_shipped)?;
        let Some(name) = name else {
            let args = with_block(&ONLY_HERE, block);
            let out = as_admin(&program, &args, WHY_ON).output();
            let out = out.map_err(|_| cannot_ask())?;
            said(&out)?;
            if let Some(kept) = read(&file) {
                keep(&file, &Kept { off: true, ..kept });
            }
            settle(&program);
            return Ok(not_blocked(&out));
        };
        let view = session.view()?;
        let server = view.server.clone().ok_or_else(crate::error::signed_out)?;
        let mut made = None;
        let out = with_token(
            |pipe| {
                let pipe = pipe.to_string_lossy();
                let args = with_block(&["setup", &server, "--token-from", &pipe], block);
                as_admin(&program, &args, WHY_ON)
            },
            || {
                let added = add(&session, &name)?;
                made = Some(added.0);
                Ok(added.1)
            },
        );
        let done = out.and_then(|o| said(&o).map(|()| not_blocked(&o)));
        let not_blocked = match (done, made) {
            (Ok(why), Some(id)) => {
                keep(
                    &file,
                    &Kept {
                        server: view.server,
                        workspace: view.workspace,
                        id,
                        since: Some(super::local::name_now()),
                        off: false,
                    },
                );
                why
            }
            (Ok(_), None) => return Err(failed("it ended early")),
            (Err(e), id) => {
                if let Some(id) = id {
                    // Its token is of no use to anyone now.
                    let _ = api::send(&session, "DELETE", &format!("/v1/recorders/{id}"), None);
                }
                return Err(e);
            }
        };
        settle(&program);
        Ok(not_blocked)
    })
    .await
}

/// Takes the recorder off this computer. What was recorded and sent stays.
#[tauri::command]
pub async fn recorder_here_off<R: Runtime>(
    app: AppHandle<R>,
    session: State<'_, Arc<Session>>,
    id: Option<String>,
) -> Result<()> {
    if let Some(id) = &id {
        super::public_id(id)?;
    }
    let (session, file) = (session.inner().clone(), kept_in(&app)?);
    crate::blocking(move || {
        let program = shipped().ok_or_else(not_shipped)?;
        let why = "Locksmith wants to stop recording what agents do on this computer.";
        let out = as_admin(&program, &["uninstall", "--disconnect"], why).output();
        said(&out.map_err(|_| cannot_ask())?)?;
        if let Some(kept) = read(&file) {
            keep(&file, &Kept { off: true, ..kept });
        }
        let Some(id) = id else { return Ok(()) };
        match api::send(&session, "DELETE", &format!("/v1/recorders/{id}"), None) {
            // Only an owner or admin may stop a computer in the workspace, and hears that this one no longer calls.
            Ok(a) if matches!(a.status, 200 | 204 | 403 | 404) => Ok(()),
            _ => Err(err(
                Kind::Unavailable,
                "This computer is no longer recorded, but the workspace could not be told. An owner or admin can stop it in the console, on Machines.",
            )),
        }
    })
    .await
}

/// Puts the recorder this app came with in place of the installed one, and starts it again.
#[tauri::command]
pub async fn recorder_here_update() -> Result<()> {
    crate::blocking(|| {
        let program = shipped().ok_or_else(not_shipped)?;
        let why = "Locksmith wants to update Agent Audit on this computer.";
        let out = as_admin(&program, &["update"], why).output();
        said(&out.map_err(|_| cannot_ask())?)?;
        settle(&program);
        Ok(())
    })
    .await
}

/// Opens the setting of macOS where the user allows the recorder, and shows the program to drag into its list.
#[tauri::command]
pub async fn recorder_here_allow() -> Result<()> {
    crate::blocking(|| {
        let program = status(&shipped().ok_or_else(not_shipped)?)?.program;
        let settings = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
        let open = |args: &[&str]| {
            let done = Command::new("/usr/bin/open").args(args).status();
            done.is_ok_and(|s| s.success())
        };
        let app = shown(&program);
        // So that the list has its name and icon at once.
        let _ = Command::new(REGISTER).arg("-f").arg(app).status();
        open(&["-R", &app.to_string_lossy()]);
        // Last, so it is in front.
        open(&[settings]).then_some(()).ok_or_else(|| {
            err(
                Kind::Unavailable,
                "Open System Settings, Privacy & Security, Full Disk Access yourself.",
            )
        })
    })
    .await
}

/// The recorder this app came with. On macOS it is in a small app of its own, which has the name and the icon that the
/// settings show.
pub fn shipped() -> Option<PathBuf> {
    shipped_with(&std::env::current_exe().ok()?)
}

fn shipped_with(app: &Path) -> Option<PathBuf> {
    let folder = app.parent()?;
    let own = folder
        .parent()
        .filter(|_| MAC)
        .map(|c| c.join("Helpers/Locksmith.app/Contents/MacOS").join(PROGRAM));
    own.into_iter()
        .chain([folder.join(PROGRAM)])
        .find(|p| p.is_file())
}

/// The app around a program of macOS, or the program when it has none.
fn shown(program: &Path) -> &Path {
    program
        .ancestors()
        .find(|p| p.extension().is_some_and(|e| e == "app"))
        .unwrap_or(program)
}

pub fn not_shipped() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "This version of the app came without Agent Audit.",
    )
}

pub fn cannot_ask() -> crate::error::Error {
    err(
        Kind::Unavailable,
        "This computer cannot ask for an administrator's password here.",
    )
}

fn failed(why: &str) -> crate::error::Error {
    err(
        Kind::Unavailable,
        format!("Agent Audit could not be set up: {why}."),
    )
}

fn status(program: &Path) -> Result<Status> {
    Command::new(program)
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .and_then(|o| serde_json::from_slice(&o.stdout).ok())
        .ok_or_else(|| err(Kind::Unavailable, "Agent Audit does not answer."))
}

/// The recorder needs a moment to say that it records, or that macOS does not let it.
pub fn settle(program: &Path) {
    for _ in 0..20 {
        if status(program).is_ok_and(|s| !matches!(s.state.as_str(), "not_running" | PAUSED)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `program args` with administrator rights. The system shows `why`, or the command, and asks for the password.
pub fn as_admin(program: &Path, args: &[&str], why: &str) -> Command {
    // Each word is quoted by AppleScript itself, so none can add a command.
    const ASK: &str = r#"on run argv
set asked to ""
repeat with a in rest of argv
set asked to asked & quoted form of (contents of a) & " "
end repeat
do shell script asked with prompt (item 1 of argv) with administrator privileges
end run"#;
    let mut c = if MAC {
        let mut c = Command::new("/usr/bin/osascript");
        c.args(["-e", ASK, why]);
        c
    } else {
        Command::new("/usr/bin/pkexec")
    };
    c.arg(program).args(args).stdin(Stdio::null());
    c
}

fn with_block<'a>(args: &[&'a str], block: bool) -> Vec<&'a str> {
    args.iter().copied().chain(block.then_some(BLOCK)).collect()
}

/// Why secret files are not kept from agents, when the rest was done.
fn not_blocked(out: &Output) -> Option<String> {
    let text = String::from_utf8_lossy(&out.stderr);
    own_words(&text).map(|why| guard::failed(why).message)
}

/// What the recorder's program said last of what went wrong. It holds no token. AppleScript puts its number behind it:
/// " (1)".
fn own_words(text: &str) -> Option<&str> {
    let (_, why) = text.rsplit_once(&format!("{PROGRAM}: "))?;
    let why = why.lines().next().unwrap_or_default().trim();
    let why = why.rsplit_once(" (").map_or(why, |(w, n)| {
        let number = n
            .strip_suffix(')')
            .is_some_and(|n| n.parse::<i32>().is_ok());
        if number { w } else { why }
    });
    Some(why.trim_end_matches('.'))
}

/// What the administrator's command came to.
pub fn said(out: &Output) -> Result<()> {
    said_or(out, failed)
}

/// Like [`said`], with `failed` to say in a sentence what the program answered.
pub fn said_or(out: &Output, failed: impl Fn(&str) -> crate::error::Error) -> Result<()> {
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    if let Some(why) = own_words(&text) {
        return Err(failed(why));
    }
    // 126: the password window was closed. 127: polkit did not allow it, or nobody could be asked. -128: macOS.
    match out.status.code() {
        Some(126) if !MAC => Err(not_confirmed()),
        Some(127) if !MAC => Err(cannot_ask()),
        _ if text.contains("(-128)") => Err(not_confirmed()),
        _ => Err(failed("the system did not run it")),
    }
}

fn not_confirmed() -> crate::error::Error {
    err(
        Kind::Denied,
        "You did not confirm, so nothing was changed. The rest of the app works without it.",
    )
}

/// Runs the command that `start` makes for a pipe, and once it reads there, which is after the password, gives it the
/// token that `make` gets. Without a yes there is no token at all.
fn with_token(
    start: impl FnOnce(&Path) -> Command,
    make: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Output> {
    let folder = Folder::new()?;
    let pipe = folder.0.join("token");
    let made = Command::new("/usr/bin/mkfifo")
        .args(["-m", "600"])
        .arg(&pipe)
        .status();
    if !made.is_ok_and(|s| s.success()) {
        return Err(failed("no pipe could be made"));
    }
    let child = start(&pipe)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| cannot_ask())?;
    let (ended, end) = std::sync::mpsc::channel();
    let at = pipe.clone();
    let wait = std::thread::spawn(move || {
        let out = child.wait_with_output();
        let _ = ended.send(());
        // Opening it below waits for a reader, so a command that ended without reading must not leave it waiting. Kept
        // open until that is over.
        (out, File::options().read(true).write(true).open(at))
    });
    let to = File::options().write(true).open(&pipe);
    let given = if end.try_recv().is_ok() {
        Ok(())
    } else {
        make().map(|token| {
            if let Ok(mut to) = to {
                // One that ended meanwhile says why itself.
                let _ = to
                    .write_all(token.as_bytes())
                    .and_then(|()| to.write_all(b"\n"));
            }
        })
    };
    let out = wait.join().map_err(|_| failed("it ended early"))?.0;
    given?;
    out.map_err(|_| failed("it ended early"))
}

/// A folder only this user can open, gone when this ends.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Result<Self> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let at = std::env::temp_dir().join(format!("locksmith-{}-{now}", std::process::id()));
        // Refuses one that is there already.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&at)
            .map_err(|_| failed("no folder could be made"))?;
        Ok(Self(at))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Makes this computer at the server: its id and its token.
fn add(session: &Session, name: &str) -> Result<(String, Zeroizing<String>)> {
    let body = serde_json::json!({ "name": name }).to_string();
    let answer = api::send(session, "POST", "/v1/recorders", Some(&body))?;
    added(answer.status, answer.body)
}

fn added(status: u16, mut body: String) -> Result<(String, Zeroizing<String>)> {
    let read = match status {
        201 => serde_json::from_str::<Added>(&body).map_err(|_| failed("the server's answer")),
        403 => Err(err(
            Kind::Denied,
            "You cannot turn this on in this workspace.",
        )),
        409 => Err(err(
            Kind::BadRequest,
            "Too many machines are connected. An owner or admin can stop the ones that are no longer used.",
        )),
        _ => super::interpret(status, "").and(Err(failed("the server did not take it"))),
    };
    body.zeroize();
    let a = read?;
    let token = Zeroizing::new(a.token);
    super::public_id(&a.id)?;
    Ok((a.id, token))
}

fn kept_in<R: Runtime>(app: &AppHandle<R>) -> Result<PathBuf> {
    let folder = app.path().app_config_dir();
    folder
        .map(|f| f.join("agent-audit.json"))
        .map_err(|_| failed("there is no folder for the app"))
}

fn read(file: &Path) -> Option<Kept> {
    serde_json::from_slice(&std::fs::read(file).ok()?).ok()
}

/// Without it the computer is still recorded; the app only does not know which one of the list it is.
fn keep(file: &Path, kept: &Kept) {
    if let (Some(folder), Ok(text)) = (file.parent(), serde_json::to_vec(kept)) {
        let _ = std::fs::create_dir_all(folder);
        let _ = std::fs::write(file, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn sh(script: &str, pipe: &Path) -> Command {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", script, "sh"]).arg(pipe);
        c
    }

    fn ended(code: i32, stderr: &str) -> Output {
        Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: vec![],
            stderr: stderr.into(),
        }
    }

    #[test]
    fn the_token_is_made_after_the_yes_and_reaches_the_recorder() {
        let mut folder = PathBuf::new();
        let out = with_token(
            |p| {
                folder = p.parent().unwrap().to_owned();
                sh("head -n 1 < \"$1\"", p)
            },
            || Ok(Zeroizing::new("lsrec_a".to_owned())),
        );
        assert_eq!(out.unwrap().stdout, b"lsrec_a\n");
        assert!(!folder.exists());
    }

    #[test]
    fn without_a_yes_no_token_is_made() {
        for _ in 0..20 {
            let out = with_token(|p| sh("exit 126", p), || panic!("a token was made"));
            assert_eq!(out.unwrap().status.code(), Some(126));
        }
        let none = with_token(|_| Command::new("/no/such/program"), || panic!());
        assert_eq!(none.unwrap_err().kind, Kind::Unavailable);
    }

    #[test]
    fn a_server_that_says_no_ends_the_recorder_too() {
        let out = with_token(
            |p| sh("read a < \"$1\"; exit 1", p),
            || Err(err(Kind::Denied, "no")),
        );
        assert_eq!(out.unwrap_err().message, "no");
    }

    #[test]
    fn what_went_wrong_is_said_in_words() {
        assert!(said(&ended(0, "")).is_ok());
        let e = said(&ended(1, "execution error: User canceled. (-128)")).unwrap_err();
        assert_eq!(e.kind, Kind::Denied);
        let own =
            "execution error: locksmith-agent-audit: not connected: the server answered 500 (1)\n";
        assert_eq!(
            said(&ended(1, own)).unwrap_err().message,
            "Agent Audit could not be set up: not connected: the server answered 500."
        );
        let e = said(&ended(1, "locksmith-agent-audit: it is off (now)\n")).unwrap_err();
        assert!(e.message.ends_with("it is off (now)."));
        assert!(
            said(&ended(1, "odd"))
                .unwrap_err()
                .message
                .contains("did not run")
        );
        if !MAC {
            assert_eq!(said(&ended(126, "")).unwrap_err().kind, Kind::Denied);
            assert_eq!(said(&ended(127, "")).unwrap_err().kind, Kind::Unavailable);
        }
    }

    #[test]
    fn it_is_recorded_also_when_secret_files_cannot_be_blocked() {
        assert_eq!(
            with_block(&ONLY_HERE, true),
            ["install", "--disconnect", "--block"]
        );
        assert_eq!(with_block(&ONLY_HERE, false), ONLY_HERE);
        assert_eq!(not_blocked(&ended(0, "a note of systemd\n")), None);
        let out = ended(
            0,
            "locksmith-agent-audit: secrets are NOT blocked: a test file was read all the same\n",
        );
        assert!(said(&out).is_ok());
        assert_eq!(
            not_blocked(&out).unwrap(),
            "Secret files are not blocked: a test file was read all the same."
        );
    }

    #[test]
    fn a_new_computer_gives_an_id_and_a_token_or_a_reason() {
        let (id, token) =
            added(201, r#"{"id":"rcc_1","name":"a","token":"lsrec_x"}"#.into()).unwrap();
        assert_eq!((id.as_str(), token.as_str()), ("rcc_1", "lsrec_x"));
        for (status, body, kind) in [
            (201, "odd", Kind::Unavailable),
            (201, r#"{"id":"../a","token":"lsrec_x"}"#, Kind::BadRequest),
            (200, "", Kind::Unavailable),
            (401, "", Kind::SignedOut),
            (403, "", Kind::Denied),
            (409, "", Kind::BadRequest),
            (500, "", Kind::Unavailable),
        ] {
            assert_eq!(
                added(status, body.into()).unwrap_err().kind,
                kind,
                "{status}"
            );
        }
    }

    #[test]
    fn the_id_is_kept_without_the_token() {
        let folder = Folder::new().unwrap();
        let file = folder.0.join("in/agent-audit.json");
        assert!(read(&file).is_none());
        let kept = Kept {
            server: Some("https://a.test".into()),
            workspace: Some("org_1".into()),
            id: "rcc_1".into(),
            since: Some("2026-12-27T080000".into()),
            off: true,
        };
        keep(&file, &kept);
        assert_eq!(read(&file), Some(kept));
        // One from before `off` was kept is on.
        std::fs::write(
            &file,
            r#"{"server":"https://a.test","workspace":"org_1","id":"rcc_1"}"#,
        )
        .unwrap();
        assert!(!read(&file).unwrap().off);
        std::fs::write(&file, "odd").unwrap();
        assert!(read(&file).is_none());
    }

    #[test]
    fn the_recorder_is_asked_how_it_is() {
        use std::os::unix::fs::PermissionsExt;
        let folder = Folder::new().unwrap();
        let program = folder.0.join("recorder");
        let answer = r#"{"state":"needs_access","current":true,"program":"/x"}"#;
        std::fs::write(&program, format!("#!/bin/sh\necho '{answer}'\n")).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A test beside this one may start a program while the file is still open for writing here.
        let s = (0..100)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(5));
                status(&program).ok()
            })
            .unwrap();
        assert_eq!((s.state.as_str(), s.current), ("needs_access", true));
        assert!(!s.renewing, "one from before it could");
        settle(&program);
        assert!(status(&folder.0.join("none")).is_err());
    }

    #[test]
    fn the_recorder_has_an_app_of_its_own_on_macos() {
        let folder = Folder::new().unwrap();
        let app = folder.0.join("Contents/MacOS/locksmith-desktop");
        assert!(shipped_with(&app).is_none());
        let put = |at: &str| {
            let at = folder.0.join(at).join(PROGRAM);
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::fs::write(&at, "").unwrap();
            at
        };
        let beside = put("Contents/MacOS");
        assert_eq!(shipped_with(&app), Some(beside.clone()));
        let own = put("Contents/Helpers/Locksmith.app/Contents/MacOS");
        assert_eq!(shipped_with(&app), Some(if MAC { own } else { beside }));
        assert_eq!(
            shown(Path::new("/L/Locksmith.app/Contents/MacOS/x")),
            Path::new("/L/Locksmith.app")
        );
        assert_eq!(shown(Path::new("/L/x")), Path::new("/L/x"));
    }

    #[test]
    fn the_password_is_asked_by_the_system_for_one_whole_command() {
        let c = as_admin(Path::new("/a b/p"), &["setup", "https://x.test"], "Why");
        let args: Vec<_> = c
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.ends_with(&["/a b/p".into(), "setup".into(), "https://x.test".into()]));
        let by = if MAC {
            "/usr/bin/osascript"
        } else {
            "/usr/bin/pkexec"
        };
        assert_eq!(c.get_program(), by);
    }
}
