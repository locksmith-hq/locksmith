//! Always on: the recorder starts with the computer and records every agent.
use crate::beside::Beside;
use crate::record::Keep;
use crate::{Fail, record::is_admin};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// How each system starts a program by itself. The same code knows all three, so a test on one checks them all.
#[derive(Clone, Copy, PartialEq)]
enum System {
    Linux,
    MacOs,
    Windows,
}

const HERE: System = if cfg!(target_os = "macos") {
    System::MacOs
} else if cfg!(windows) {
    System::Windows
} else {
    System::Linux
};

const UNIT: &str = "/etc/systemd/system/locksmith-agent-audit.service";
const PLIST: &str = "/Library/LaunchDaemons/com.withlocksmith.agent-audit.plist";

/// Left out only when recordings are also sent to the server.
pub const NO_NETWORK: &str = "PrivateNetwork=yes\n";

/// Where the app asks for recordings (`local.rs`). Everybody may enter it.
const RUNTIME: &str = "RuntimeDirectory=locksmith-agent-audit\nRuntimeDirectoryMode=0755\n";

/// Of an administrator's rights, only: load the kernel program, look into other programs, read their files with the rights of
/// the account that sees the recording, and stop its own `curl`. Without `PrivateTmp`, because agents write in `/tmp` too. Without `RestrictSUIDSGID`: it refuses every
/// `openat2`, which is how the file of an agent is opened safely. The last to go when memory runs out.
pub const LEAST: &str = "NoNewPrivileges=yes
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_SYS_RESOURCE CAP_SETUID CAP_SETGID
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
UMask=0077
OOMScoreAdjust=-900
LimitNOFILE=16384
";

/// Where the recorder on macOS says how it goes, for anyone to read. Only an administrator can write there, and a restart
/// of the computer empties it. launchd knows only that it started the program, not that macOS lets it record.
const SAYS: &str = "/var/run/locksmith-agent-audit.state";
/// On macOS the recorder is the program of a small app, so that the settings show it as Locksmith, with the icon. This is
/// what tells that app from the big one, which has the same name.
#[cfg(unix)]
pub const APP_ID: &str = "com.withlocksmith.agent-audit";
/// All there is in that app beside the program. Its signature covers them.
#[cfg(unix)]
pub const APP_FILES: [&str; 3] = [
    "Info.plist",
    "Resources/icon.icns",
    "_CodeSignature/CodeResources",
];
/// Where the recorder was on macOS before it had an app.
const FORMER: &str = "/Library/PrivilegedHelperTools/locksmith-agent-audit";

/// Where the recorder on Linux says that nothing is recorded because the user quit the app.
const PAUSED: &str = "/run/locksmith-agent-audit/paused";
/// Starts the recorder on Linux with the first question of the app, once the user chose that it ends at Quit.
#[cfg(target_os = "linux")]
const SOCKET_UNIT: &str = "/etc/systemd/system/locksmith-agent-audit.socket";

/// Where the app asks (`local.rs`).
pub const SOCKET_LINUX: &str = "/run/locksmith-agent-audit/recordings.sock";
pub const SOCKET_MACOS: &str = "/var/run/locksmith-agent-audit.sock";
/// What the recorder on Linux ends with when the user quit the app, so that systemd does not start it again.
pub const ENDED: u8 = 77;

/// What macOS calls the permission it needs, in the error and in the settings.
pub const ACCESS: &str = "Full Disk Access";

/// How the always-on recorder is.
#[derive(Clone, Copy, Debug, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Off,
    On,
    /// macOS waits for a person to allow it. It tries again by itself, so allowing it is all there is to do.
    NeedsAccess,
    NotRunning,
    /// The user quit the app and chose that nothing is recorded then. It starts when the app opens.
    Paused,
}

/// Said by the recorder before it ends because the user quit the app.
#[cfg(unix)]
pub fn say_paused() {
    use std::os::unix::fs::PermissionsExt;
    let at = if HERE == System::MacOs { SAYS } else { PAUSED };
    let _ = std::fs::write(at, "paused");
    // Everybody may ask, and what the service writes is only root's otherwise.
    let _ = std::fs::set_permissions(at, PermissionsExt::from_mode(0o644));
}

/// Said by the recorder: it records, or why it cannot.
pub fn say(problem: Option<&str>) {
    #[cfg(windows)]
    if problem.is_none() {
        crate::scm::running();
    }
    if HERE == System::MacOs {
        let _ = say_at(Path::new(SAYS), problem);
    } else {
        let _ = std::fs::remove_file(PAUSED);
    }
}

fn say_at(file: &Path, problem: Option<&str>) -> std::io::Result<()> {
    std::fs::write(file, word(problem))?;
    #[cfg(unix)]
    std::fs::set_permissions(file, std::os::unix::fs::PermissionsExt::from_mode(0o644))?;
    Ok(())
}

fn word(problem: Option<&str>) -> &'static str {
    match problem {
        None => "on",
        Some(p) if p.contains(ACCESS) => "access",
        Some(_) => "failed",
    }
}

/// `started`: the system started it. `said`: what it last said, where that counts.
fn state(installed: bool, started: bool, said: Option<&str>) -> State {
    match (installed, started, said) {
        (true, _, Some("paused")) => State::Paused,
        (_, true, None | Some("on")) => State::On,
        (_, true, Some("access")) => State::NeedsAccess,
        (false, false, _) => State::Off,
        _ => State::NotRunning,
    }
}

/// One thing to do with the service.
#[derive(Debug, PartialEq)]
enum Step {
    Run(Vec<String>),
    /// Windows has no program for it that says how it went without words in the language of the computer.
    Service(Service),
}

#[derive(Debug, PartialEq)]
enum Service {
    /// Set up as this file says, and started.
    Install(PathBuf),
    Stop,
    Remove,
    Runs,
}

/// What turns it on, off, and says whether it runs.
struct Plan {
    /// The settings of the service, and where they go.
    file: PathBuf,
    text: String,
    /// Stops an older one. There may be none.
    stop: Vec<Step>,
    start: Vec<Step>,
    remove: Vec<Step>,
    /// Works when it runs.
    ask: Step,
}

/// The program is copied to a folder only an administrator can write in: a service that ran a file the agent can
/// replace would give the agent administrator rights.
fn program(on: System) -> PathBuf {
    match on {
        System::Linux => "/usr/local/sbin/locksmith-agent-audit".into(),
        System::MacOs => {
            "/Library/PrivilegedHelperTools/Locksmith.app/Contents/MacOS/locksmith-agent-audit"
                .into()
        }
        System::Windows => PathBuf::from(format!(
            r"{}\Locksmith\locksmith-agent-audit.exe",
            std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())
        )),
    }
}

/// The settings of a service that may end when the user quits the app, and is started when the app opens. `app`: macOS
/// tells when this one is removed, so that the recorder leaves too (`leave.rs`). One that was made so already stays.
#[cfg(any(test, unix))]
fn that_ends(on: System, text: &str, app: Option<&Path>) -> String {
    match on {
        System::Linux if !text.contains("RestartPreventExitStatus=") => text
            .replace(
                "Restart=always\n",
                &format!(
                    "Restart=always\nRestartPreventExitStatus={ENDED}\nSuccessExitStatus={ENDED}\n"
                ),
            )
            // The socket is in there, and must be when nothing runs.
            .replace(RUNTIME, &format!("{RUNTIME}RuntimeDirectoryPreserve=yes\n")),
        System::MacOs => {
            let watch = app.map_or(String::new(), |a| {
                format!(
                    "<key>WatchPaths</key><array><string>{}</string></array>\n",
                    xml(&a.display().to_string())
                )
            });
            let mode = 0o666;
            text.replace(
                "<key>KeepAlive</key><true/>\n",
                &format!(
                    "<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n\
                     <key>Sockets</key><dict><key>Recordings</key><dict><key>SockPathName</key><string>{SOCKET_MACOS}</string>\
                     <key>SockPathMode</key><integer>{mode}</integer></dict></dict>\n{watch}"
                ),
            )
        }
        _ => text.into(),
    }
}

/// The same for the one installed here, when the user chose that.
#[cfg(unix)]
fn as_chosen(place: &crate::place::Place, text: String) -> String {
    if !crate::quit::chosen(&place.recordings()) {
        return text;
    }
    #[cfg(target_os = "macos")]
    let app = crate::leave::known_app();
    #[cfg(not(target_os = "macos"))]
    let app: Option<PathBuf> = None;
    that_ends(HERE, &text, app.as_deref())
}

#[cfg(any(test, target_os = "linux"))]
fn socket_unit() -> String {
    format!(
        "[Unit]\nDescription=Starts Locksmith Agent Audit when the Locksmith app opens\n\n[Socket]\nListenStream={SOCKET_LINUX}\n\
         SocketMode=0666\nDirectoryMode=0755\n\n[Install]\nWantedBy=sockets.target\n"
    )
}

/// Whether the recorder ends when the user quits the app (`quit.rs`). It is started again for that, and goes on in new
/// recordings. To go on after Quit needs no other service: such a one only ends when it is chosen.
#[cfg(unix)]
pub fn after_quit(place: &crate::place::Place, stop: bool) -> Result<(), Fail> {
    use crate::quit;
    need_admin()?;
    let p = plan(HERE, &[]);
    if place.given().is_some() || !p.file.exists() {
        return Err("the always-on recorder is not installed as a service".into());
    }
    let folder = place.prepare()?;
    let paused = quit::is_paused(&folder);
    if stop && quit::after(&folder) == quit::After::Locked {
        return Err(
            "a server gets the recordings of this computer, so it is always recorded".into(),
        );
    }
    if !stop {
        quit::keep(&folder)?;
        if paused {
            again(&p)?;
        }
        println!("Agents are recorded also after the user quits Locksmith.");
        return Ok(());
    }
    quit::stop(&folder)?;
    let was = std::fs::read_to_string(&p.file)?;
    let now = as_chosen(place, with_runtime(&was));
    let now_differs = now != was;
    let done = if !now_differs {
        Ok(())
    } else {
        std::fs::write(&p.file, now)
            .map_err(Fail::from)
            .and_then(|()| lend_socket())
            .and_then(|()| again(&p))
    };
    if done.is_err() {
        // As it was before: it never ends then, and it runs.
        let _ = quit::keep(&folder);
        if now_differs {
            let _ = std::fs::write(&p.file, &was);
            take_socket();
            let _ = again(&p);
        }
    }
    done?;
    println!("Nothing is recorded from when the user quits Locksmith until it opens.");
    Ok(())
}

#[cfg(unix)]
fn again(p: &Plan) -> Result<(), Fail> {
    for l in &p.stop {
        let _ = call(l);
    }
    in_the_end(|| p.start.iter().try_for_each(call), Duration::from_secs(2))
}

/// From now on systemd keeps the socket, which it only takes while the recorder does not run.
#[cfg(target_os = "linux")]
fn lend_socket() -> Result<(), Fail> {
    std::fs::write(SOCKET_UNIT, socket_unit())?;
    for l in [
        "systemctl daemon-reload",
        "systemctl stop locksmith-agent-audit.service",
        "systemctl enable --now locksmith-agent-audit.socket",
    ] {
        run(&l.split(' ').map(str::to_owned).collect::<Vec<_>>())?;
    }
    Ok(())
}

/// launchd makes it with the service.
#[cfg(all(unix, not(target_os = "linux")))]
fn lend_socket() -> Result<(), Fail> {
    Ok(())
}

/// Who installs it the next time is asked anew.
#[cfg(unix)]
fn forget_choice(place: &crate::place::Place) {
    crate::quit::forget(&place.recordings());
}

/// systemd keeps the socket no more. Without this it starts the recorder for the next question.
#[cfg(unix)]
fn take_socket() {
    #[cfg(target_os = "linux")]
    if Path::new(SOCKET_UNIT).exists() {
        let l = "systemctl disable --now locksmith-agent-audit.socket";
        let _ = run(&l.split(' ').map(str::to_owned).collect::<Vec<_>>());
        let _ = std::fs::remove_file(SOCKET_UNIT);
        let _ = run(&["systemctl".into(), "daemon-reload".into()]);
    }
}

/// Where the always-on recorder is.
pub fn program_here() -> PathBuf {
    program(HERE)
}

/// The recorder that is installed, also one from before it had an app.
fn installed() -> Option<PathBuf> {
    [program(HERE), FORMER.into()]
        .into_iter()
        .take(if HERE == System::MacOs { 2 } else { 1 })
        .find(|p| p.exists())
}

/// The app a program of macOS is in: `X.app/Contents/MacOS/program`.
pub fn app_of(program: &Path) -> Option<&Path> {
    let contents = program.parent()?.parent()?;
    (contents.file_name()? == "Contents").then(|| contents.parent())?
}

fn plan(on: System, options: &[String]) -> Plan {
    let line = |s: &str| Step::Run(s.split(' ').map(str::to_owned).collect());
    let program = program(on);
    match on {
        System::Linux => Plan {
            file: UNIT.into(),
            text: unit(&program, options),
            stop: vec![],
            start: vec![
                line("systemctl daemon-reload"),
                line("systemctl enable locksmith-agent-audit"),
                line("systemctl restart locksmith-agent-audit"),
            ],
            remove: vec![line("systemctl disable --now locksmith-agent-audit")],
            ask: line("systemctl is-active --quiet locksmith-agent-audit"),
        },
        System::MacOs => Plan {
            file: PLIST.into(),
            text: plist(&program, options),
            stop: vec![line(&format!("launchctl bootout system {PLIST}"))],
            start: vec![line(&format!("launchctl bootstrap system {PLIST}"))],
            remove: vec![line(&format!("launchctl bootout system {PLIST}"))],
            ask: line("launchctl print system/com.withlocksmith.agent-audit"),
        },
        System::Windows => {
            let file = program.with_extension("json");
            Plan {
                text: serde_json::json!(
                    ["watch"]
                        .into_iter()
                        .chain(options.iter().map(String::as_str))
                        .collect::<Vec<_>>()
                )
                .to_string(),
                stop: vec![Step::Service(Service::Stop)],
                start: vec![Step::Service(Service::Install(file.clone()))],
                remove: vec![Step::Service(Service::Remove)],
                ask: Step::Service(Service::Runs),
                file,
            }
        }
    }
}

fn unit(program: &Path, options: &[String]) -> String {
    let safe = |a: &str| {
        a.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$")
    };
    let extra: String = options
        .iter()
        .map(|a| format!(" \"{}\"", safe(a)))
        .collect();
    format!(
        "[Unit]\nDescription=Locksmith Agent Audit\nAfter=local-fs.target\nStartLimitIntervalSec=0\n\n[Service]\nType=notify\nKillMode=mixed\nWatchdogSec=60\nExecStart={} watch{extra}\nRestart=always\nRestartSec=250ms\nRestartSteps=6\nRestartMaxDelaySec=30\n\
         # It reads events and writes recordings, and needs nothing else of the computer.\nProtectHome=read-only\nProtectSystem=strict\n\
         StateDirectory=locksmith\nStateDirectoryMode=0700\n{RUNTIME}{NO_NETWORK}{LEAST}\n[Install]\nWantedBy=multi-user.target\n",
        program.display()
    )
}

/// The settings of a service from before the app could ask for recordings.
fn with_runtime(unit: &str) -> String {
    const AFTER: &str = "StateDirectoryMode=0700\n";
    let rights = |of: &'static str| of.lines().find(|l| l.starts_with("CapabilityBoundingSet="));
    let now = rights(LEAST).unwrap_or_default();
    let unit: String = unit
        .split_inclusive('\n')
        .map(|l| match l.strip_suffix('\n') {
            Some(was) if was.starts_with("CapabilityBoundingSet=") => format!("{now}\n"),
            _ => l.into(),
        })
        .collect();
    let unit = unit.as_str();
    if unit.contains(RUNTIME) {
        return unit.into();
    }
    unit.replace(AFTER, &format!("{AFTER}{RUNTIME}"))
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Whose it is, so that macOS shows the Locksmith app with its icon in Login Items & Extensions, and not the name of the
/// program's file.
const BELONGS: &str =
    "<key>AssociatedBundleIdentifiers</key><array><string>dev.locksmith.desktop</string></array>\n";

/// Without it macOS holds a service back behind the apps. When a build needs every core, `eslogger` then falls minutes behind
/// and keeps gigabytes of events in memory.
const AS_AN_APP: &str = "<key>ProcessType</key><string>Interactive</string>\n";

fn plist(program: &Path, options: &[String]) -> String {
    let args: String = [program.display().to_string(), "watch".into()]
        .into_iter()
        .chain(options.iter().cloned())
        .map(|a| format!("<string>{}</string>", xml(&a)))
        .collect();
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\"><dict>\n<key>Label</key><string>com.withlocksmith.agent-audit</string>\n<key>ProgramArguments</key><array>{args}</array>\n\
         {BELONGS}{AS_AN_APP}<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><true/>\n<key>StandardErrorPath</key><string>/Library/Logs/locksmith-agent-audit.log</string>\n</dict></plist>\n"
    )
}

fn call(step: &Step) -> Result<(), Fail> {
    match step {
        Step::Run(line) => run(line),
        #[cfg(windows)]
        Step::Service(what) => match what {
            Service::Install(file) => {
                let options: Vec<String> = serde_json::from_slice(&std::fs::read(file)?)?;
                crate::scm::install(&program(HERE), &options)
            }
            Service::Stop => crate::scm::stop(),
            Service::Remove => crate::scm::remove(),
            Service::Runs => crate::scm::runs()
                .then_some(())
                .ok_or("it does not run".into()),
        },
        #[cfg(not(windows))]
        Step::Service(_) => Err("only on Windows".into()),
    }
}

fn run(line: &[String]) -> Result<(), Fail> {
    let out = Command::new(&line[0])
        .args(&line[1..])
        .output()
        .map_err(|e| format!("{}: {e}", line[0]))?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{}: {}",
        line.join(" "),
        String::from_utf8_lossy(&out.stderr).trim()
    )
    .into())
}

fn need_admin() -> Result<(), Fail> {
    if is_admin() {
        // The password question of macOS gives the rights, and leaves the person's own number beside them.
        #[cfg(unix)]
        // SAFETY: takes a number and only changes this process.
        unsafe {
            libc::setuid(0)
        };
        Ok(())
    } else {
        Err("this needs administrator rights".into())
    }
}

fn put(from: &Path, to: &Path) -> Result<(), Fail> {
    if let Some(d) = to.parent() {
        std::fs::create_dir_all(d)?;
    }
    // Written beside it and moved over, so a running copy can be replaced.
    let new = to.with_extension("new");
    std::fs::copy(from, &new)?;
    #[cfg(unix)]
    {
        std::fs::set_permissions(&new, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        std::os::unix::fs::chown(&new, Some(0), Some(0))?;
    }
    std::fs::rename(&new, to)?;
    Ok(())
}

/// Puts the program in place, with its app on macOS.
fn put_here(from: &Path) -> Result<(), Fail> {
    let to = program(HERE);
    match app_of(&to) {
        Some(app) => put_app(from, &to, app),
        None => put(from, &to),
    }
}

/// Like [`put`], for the app around the program. Only the files that belong there are taken: the folder they come from can
/// be one that everybody writes in. A program without an app goes in without its name and icon.
#[cfg(unix)]
fn put_app(from: &Path, to: &Path, app: &Path) -> Result<(), Fail> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let new = app.with_extension("new");
    let old = app.with_extension("old");
    for left in [&new, &old] {
        if left.exists() {
            std::fs::remove_dir_all(left)?;
        }
    }
    let inside = new.join("Contents");
    put(from, &new.join(to.strip_prefix(app)?))?;
    let given = app_of(from).map(|a| a.join("Contents")).filter(|c| {
        std::fs::read_to_string(c.join("Info.plist")).is_ok_and(|t| t.contains(APP_ID))
    });
    for name in APP_FILES.iter().filter(|_| given.is_some()) {
        let file = given.as_ref().map(|c| c.join(name)).unwrap_or_default();
        // Not through a link, which could name a file only an administrator can read.
        let mut file = std::fs::File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&file)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        let to = inside.join(name);
        std::fs::create_dir_all(to.parent().unwrap_or(&inside))?;
        std::io::copy(&mut file, &mut std::fs::File::create(&to)?)?;
        std::fs::set_permissions(&to, PermissionsExt::from_mode(0o644))?;
    }
    for folder in ["", "MacOS", "Resources", "_CodeSignature"] {
        let folder = inside.join(folder);
        if folder.exists() {
            std::fs::set_permissions(&folder, PermissionsExt::from_mode(0o755))?;
        }
    }
    std::fs::set_permissions(&new, PermissionsExt::from_mode(0o755))?;
    if app.exists() {
        std::fs::rename(app, &old)?;
    }
    if let Err(e) = std::fs::rename(&new, app) {
        let _ = std::fs::rename(&old, app);
        return Err(e.into());
    }
    let _ = std::fs::remove_dir_all(&old);
    Ok(())
}

#[cfg(windows)]
fn put_app(from: &Path, to: &Path, _: &Path) -> Result<(), Fail> {
    put(from, to)
}

/// The settings of a service on macOS that started the program where it was before, or that lacks what a new one has.
fn moved(text: &str, to: &Path) -> String {
    let mut text = text.replace(
        &format!("<string>{FORMER}</string>"),
        &format!("<string>{}</string>", to.display()),
    );
    for says in [BELONGS, AS_AN_APP] {
        if !text.contains(says) {
            text = text.replace(
                "<key>RunAtLoad</key>",
                &format!("{says}<key>RunAtLoad</key>"),
            );
        }
    }
    text
}

/// Lets an installed recorder reach the network, or no longer.
pub fn network(on: bool) -> Result<(), Fail> {
    let p = plan(HERE, &[]);
    if HERE != System::Linux || !p.file.exists() {
        return Ok(());
    }
    let text = std::fs::read_to_string(&p.file)?;
    let new = with_network(&text, on);
    if new != text {
        std::fs::write(&p.file, new)?;
        p.start.iter().try_for_each(|l| call(l))?;
    }
    Ok(())
}

fn with_network(unit: &str, on: bool) -> String {
    let without = unit.replace(NO_NETWORK, "");
    if on {
        without
    } else {
        without.replace("NoNewPrivileges", &format!("{NO_NETWORK}NoNewPrivileges"))
    }
}

pub fn install(place: &crate::place::Place, agents: &[String], keep: Keep) -> Result<(), Fail> {
    let mut options = keep.options();
    options.extend(agents.iter().flat_map(|a| ["--agent".into(), a.clone()]));
    install_with(place, &options)
}

fn install_with(place: &crate::place::Place, options: &[String]) -> Result<(), Fail> {
    need_admin()?;
    if let Some(to) = place.given() {
        // Its service may write in one folder only.
        return Err(format!(
            "the always-on recorder has a folder of its own, so it cannot use {}",
            to.display()
        )
        .into());
    }
    let p = plan(HERE, options);
    for l in &p.stop {
        let _ = call(l);
    }
    put_here(&std::env::current_exe()?)?;
    #[cfg(target_os = "macos")]
    crate::leave::came_with(&std::env::current_exe()?);
    let sends = crate::send::Server::read(&place.recordings()).is_some();
    let text = with_network(&p.text, sends || HERE != System::Linux);
    #[cfg(unix)]
    let text = as_chosen(place, text);
    std::fs::write(&p.file, text)?;
    // What an earlier one said is not about this one.
    let _ = std::fs::remove_file(SAYS);
    p.start.iter().try_for_each(|l| call(l))?;
    if HERE == System::MacOs {
        println!(
            "Allow Locksmith once in System Settings, Privacy & Security, Full Disk Access: {}",
            program(HERE).display()
        );
    }
    println!("Every agent on this computer is recorded from now on.");
    hooks();
    Ok(())
}

/// For `start`, with the systemd of a machine that has one: installs it with these options, or runs the installed one, with
/// this version.
#[cfg(target_os = "linux")]
pub fn ensure(place: &crate::place::Place, options: &[String]) -> Result<(), Fail> {
    let p = plan(HERE, options);
    let settled = std::fs::read_to_string(&p.file).is_ok_and(|t| t == with_network(&p.text, true))
        && same(&std::env::current_exe()?, &program(HERE)).unwrap_or(false)
        && call(&p.ask).is_ok();
    if settled {
        println!("Every agent on this computer is recorded already.");
        return Ok(());
    }
    install_with(place, options)
}

/// Puts this program where only an administrator can write.
#[cfg(target_os = "linux")]
pub fn put_program() -> Result<(), Fail> {
    let (me, to) = (std::env::current_exe()?, program(HERE));
    if same(&me, &to).unwrap_or(false) {
        return Ok(());
    }
    put_here(&me)
}

/// Sets up the hooks of every agent that has settings for the whole computer.
pub fn hooks() {
    crate::hook::for_everyone(Path::new("/"));
    #[cfg(unix)]
    crate::hook::for_each_person(&program(HERE));
}

/// Turned on by another program, with one question for the administrator's password: this computer is connected, then
/// records. One that was already installed keeps its settings.
pub fn setup(
    place: &crate::place::Place,
    url: &str,
    token: Option<&Path>,
    keep: Keep,
    more: &dyn Beside,
) -> Result<(), Fail> {
    need_admin()?;
    crate::send::connect(place, url, token)?;
    if plan(HERE, &[]).file.exists() {
        return update(more);
    }
    let done = install(place, &[], keep);
    if done.is_err() {
        // All or nothing: half of it would look like a recorder that stopped.
        let _ = uninstall(place, more);
        let _ = crate::send::disconnect(place);
    }
    done
}

/// Puts this version in place of the installed one, which keeps its settings.
pub fn update(more: &dyn Beside) -> Result<(), Fail> {
    need_admin()?;
    let done = replace(more);
    // The recorder that started this one is stopped by now, so nobody else takes the copy away.
    #[cfg(target_os = "macos")]
    if std::env::current_exe().is_ok_and(|me| crate::renew::is_staged(&me)) {
        crate::renew::clean();
    }
    done
}

/// Does it until it works, a few times: what was stopped a moment ago may not have ended yet, and a recorder that is not
/// started again records nothing.
fn in_the_end(mut start: impl FnMut() -> Result<(), Fail>, wait: Duration) -> Result<(), Fail> {
    for _ in 0..5 {
        if start().is_ok() {
            return Ok(());
        }
        std::thread::sleep(wait);
    }
    start()
}

fn replace(more: &dyn Beside) -> Result<(), Fail> {
    let p = plan(HERE, &[]);
    if !p.file.exists() {
        return Err("it is not installed".into());
    }
    let stop = || {
        for l in &p.stop {
            let _ = call(l);
        }
    };
    // Windows does not replace a program that runs. Elsewhere the one from before records until all is ready, so what
    // fails here stops nothing.
    if HERE == System::Windows {
        stop();
    }
    let me = std::env::current_exe()?;
    put_here(&me)?;
    // One that the recorder checked and started itself is a copy, of the app that is known already.
    #[cfg(target_os = "macos")]
    if !crate::renew::is_staged(&me) {
        crate::leave::came_with(&me);
    }
    let was = std::fs::read_to_string(&p.file)?;
    let now = with_runtime(&moved(&was, &program(HERE)));
    if now != was {
        std::fs::write(&p.file, now)?;
        let _ = std::fs::remove_file(FORMER);
    }
    // The agents call it by its place too, and a new version may set them up in another way.
    crate::hook::for_everyone(Path::new("/"));
    #[cfg(unix)]
    crate::hook::for_each_person(&program(HERE));
    if HERE != System::Windows {
        stop();
    }
    let _ = std::fs::remove_file(SAYS);
    in_the_end(|| p.start.iter().try_for_each(call), Duration::from_secs(2))?;
    more.updated()?;
    println!("Updated to {}.", env!("CARGO_PKG_VERSION"));
    Ok(())
}

pub fn uninstall(place: &crate::place::Place, more: &dyn Beside) -> Result<(), Fail> {
    need_admin()?;
    let p = plan(HERE, &[]);
    more.uninstall(place)?;
    #[cfg(target_os = "macos")]
    crate::renew::clean();
    #[cfg(target_os = "linux")]
    if crate::start::stop(place) && !p.file.exists() {
        crate::hook::for_nobody(Path::new("/"));
        std::fs::remove_file(program(HERE))?;
        println!("Agents are no longer recorded. The recordings are still there.");
        return Ok(());
    }
    if !p.file.exists() {
        return Err("it is not installed".into());
    }
    // First, because the app is open and asks again as soon as it is cut off.
    #[cfg(unix)]
    take_socket();
    for l in &p.remove {
        // One that does not run cannot be stopped, and is still removed.
        if let Err(e) = call(l) {
            eprintln!("{e}");
        }
    }
    crate::hook::for_nobody(Path::new("/"));
    std::fs::remove_file(&p.file)?;
    let _ = std::fs::remove_file(SAYS);
    #[cfg(unix)]
    forget_choice(place);
    // Windows does not remove a program that runs. The recorder needs a moment to end, and this may be the same program.
    let mut gone = std::fs::remove_file(program(HERE));
    for _ in 0..50 {
        if gone.is_ok() || HERE != System::Windows {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
        gone = std::fs::remove_file(program(HERE));
    }
    if HERE == System::MacOs {
        // One of the two, or both when an update was cut short.
        let former = std::fs::remove_file(FORMER);
        gone = app_of(&program(HERE)).map_or(Ok(()), std::fs::remove_dir_all);
        gone = gone.or(former);
    }
    if let Err(e) = gone {
        eprintln!("{} is still there: {e}", program(HERE).display());
    }
    println!("Agents are no longer recorded. The recordings are still there.");
    Ok(())
}

/// Whether the always-on recorder is set up and running. Needs no administrator rights.
pub fn status(place: &crate::place::Place, as_data: bool) -> Result<(), Fail> {
    let there = installed();
    let installed = there.is_some();
    let said = match HERE {
        System::MacOs => Some(std::fs::read_to_string(SAYS).unwrap_or_default()),
        _ => std::fs::read_to_string(PAUSED).ok(),
    };
    #[cfg(target_os = "linux")]
    let kept = crate::start::keeper().is_some();
    #[cfg(not(target_os = "linux"))]
    let kept = false;
    let state = state(
        installed,
        kept || call(&plan(HERE, &[]).ask).is_ok(),
        said.as_deref(),
    );
    let folder = place.recordings();
    let server = crate::send::Server::read(&folder).map(|s| s.url);
    let sending = server.as_ref().map(|_| crate::send::State::read(&folder));
    if as_data {
        let version = env!("CARGO_PKG_VERSION");
        // Whether the installed program is this one: an app that ships a newer one can offer it.
        let place = there.unwrap_or_else(|| program(HERE));
        let current =
            installed && same(&std::env::current_exe()?, &place)? && place == program(HERE);
        let running = state == State::On;
        #[cfg(target_os = "macos")]
        // It is stopped for a moment when the new one was just put in place.
        let renewing = installed
            && (!current || state == State::NotRunning)
            && crate::renew::soon_here(&std::env::current_exe()?);
        #[cfg(not(target_os = "macos"))]
        let renewing = false;
        println!(
            "{}",
            serde_json::json!({"version": version, "installed": installed, "current": current, "renewing": renewing, "state": state, "program": place, "running": running, "recordings": folder, "server": server, "sending": sending})
        );
        return Ok(());
    }
    println!("{}\nRecordings: {}", words(state), folder.display());
    if let Some(s) = server {
        println!(
            "Also kept at: {s}\n{}",
            how(
                &sending.unwrap_or_default(),
                crate::hook::now() / 1_000_000_000
            )
        );
    }
    Ok(())
}

/// How the sending goes, in words.
fn how(s: &crate::send::State, now: u64) -> String {
    let last = s.sent.map_or("nothing was sent yet".into(), |t| {
        let ago = now.saturating_sub(t);
        match ago {
            0..120 => "last sent just now".into(),
            120..7200 => format!("last sent {} minutes ago", ago / 60),
            _ => format!("last sent {} hours ago", ago / 3600),
        }
    });
    match &s.problem {
        Some(p) => format!("  NOT ARRIVING: {p} ({last}). It is tried again by itself."),
        None => format!("  Sending works: {last}."),
    }
}

fn words(state: State) -> &'static str {
    match state {
        State::On => "On: every agent on this computer is recorded.",
        State::NeedsAccess => {
            "NOT RECORDING: allow Locksmith in System Settings, Privacy & Security, Full Disk Access. It starts by itself then."
        }
        State::NotRunning => "Installed, but not running.",
        State::Paused => "Paused: the user quit Locksmith. It records again when the app opens.",
        State::Off => "Off. `locksmith-agent-audit install` turns it on.",
    }
}

fn same(a: &Path, b: &Path) -> std::io::Result<bool> {
    Ok(std::fs::metadata(a)?.len() == std::fs::metadata(b)?.len()
        && std::fs::read(a)? == std::fs::read(b)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_says_when_nothing_arrives_at_the_server() {
        let s = |sent, problem: Option<&str>| crate::send::State {
            sent,
            problem: problem.map(str::to_owned),
        };
        assert!(how(&s(None, None), 9).contains("nothing was sent yet"));
        assert!(how(&s(Some(5), None), 9).contains("just now"));
        assert!(how(&s(Some(0), None), 600).contains("10 minutes ago"));
        let bad = how(&s(Some(0), Some("offline")), 36_000);
        assert!(bad.contains("NOT ARRIVING: offline") && bad.contains("10 hours ago"));
    }

    #[test]
    fn a_recorder_that_does_not_start_at_once_is_started_again() {
        let mut tries = 0;
        let mut works_at = |n| {
            tries = 0;
            let start = || {
                tries += 1;
                (tries >= n).then_some(()).ok_or("busy".into())
            };
            let done = in_the_end(start, Duration::ZERO).is_ok();
            (done, tries)
        };
        assert_eq!(works_at(1), (true, 1));
        assert_eq!(works_at(4), (true, 4));
        assert_eq!(works_at(9), (false, 6));
    }

    #[test]
    fn a_name_cannot_add_a_setting_to_the_service() {
        let odd = vec![
            "--agent".to_owned(),
            "a\" --to /tmp \"".to_owned(),
            "--agent".to_owned(),
            "<x>&".to_owned(),
        ];
        assert!(
            plan(System::Linux, &odd)
                .text
                .contains(r#""--agent" "a\" --to /tmp \"""#)
        );
        assert!(
            plan(System::MacOs, &odd)
                .text
                .contains("<string>&lt;x&gt;&amp;</string>")
        );
        let w = plan(System::Windows, &odd).text;
        let given: Vec<String> = serde_json::from_str(&w).unwrap();
        assert_eq!((given[0].as_str(), &given[1..]), ("watch", &odd[..]));
        assert!(plan(System::Linux, &[]).text.contains(" watch\n"));
    }

    #[test]
    fn an_update_lets_the_app_ask_a_recorder_from_before() {
        let unit = plan(System::Linux, &[]).text;
        // It could not read files with the rights of another account either.
        let before = unit
            .replace(RUNTIME, "")
            .replace(" CAP_SETUID CAP_SETGID", "");
        assert!(before.contains("CAP_SYS_RESOURCE\n"));
        assert!(before != unit && with_runtime(&before) == unit);
        assert_eq!(with_runtime(&unit), unit);
        let mac = plan(System::MacOs, &[]).text;
        assert_eq!(with_runtime(&mac), mac);
    }

    #[test]
    fn a_service_that_ends_at_quit_is_started_by_the_app_and_an_update_keeps_it_so() {
        let unit = plan(System::Linux, &[]).text;
        let ends = that_ends(System::Linux, &unit, None);
        assert!(ends.contains("Restart=always\nRestartPreventExitStatus=77\n"));
        assert!(ends.contains("RuntimeDirectoryPreserve=yes\n"));
        assert_eq!(that_ends(System::Linux, &ends, None), ends);
        assert_eq!(with_runtime(&ends), ends);
        assert_eq!(with_network(&with_network(&ends, true), false), ends);
        assert!(socket_unit().contains(SOCKET_LINUX));

        let to = program(System::MacOs);
        let app = Path::new("/Applications/A & B/Locksmith.app");
        let ends = that_ends(System::MacOs, &plist(&to, &[]), Some(app));
        for has in [
            "<key>SuccessfulExit</key><false/>",
            SOCKET_MACOS,
            "<string>/Applications/A &amp; B/Locksmith.app</string>",
            "<key>RunAtLoad</key><true/>",
        ] {
            assert!(ends.contains(has), "{has}");
        }
        assert_eq!(
            moved(&that_ends(System::MacOs, &ends, Some(app)), &to),
            ends
        );
        assert!(!that_ends(System::MacOs, &plist(&to, &[]), None).contains("WatchPaths"));
        assert_eq!(that_ends(System::Windows, "[]", None), "[]");
    }

    #[test]
    fn it_has_no_network_until_it_sends() {
        let unit = plan(System::Linux, &[]).text;
        assert!(unit.contains(NO_NETWORK) && with_network(&unit, false) == unit);
        let open = with_network(&unit, true);
        assert!(!open.contains("PrivateNetwork") && with_network(&open, false) == unit);
    }

    #[test]
    fn each_system_starts_the_protected_copy_and_keeps_it_running() {
        for (on, keeps) in [
            (System::Linux, "Restart=always"),
            (System::MacOs, "<key>KeepAlive</key><true/>"),
        ] {
            let p = plan(on, &[]);
            assert!(p.text.contains(keeps) && p.text.contains(&program(on).display().to_string()));
            assert!(!p.start.is_empty() && !p.remove.is_empty() && p.ask != p.start[0]);
        }
        let p = plan(System::Windows, &[]);
        assert_eq!(p.start, [Step::Service(Service::Install(p.file))]);
    }

    #[test]
    fn a_recorder_that_macos_does_not_let_record_is_not_on() {
        let missing = format!("Allow it in System Settings, {ACCESS}");
        for (installed, started, said, is, in_words) in [
            (true, true, None, State::On, "On"),
            (true, true, Some(word(None)), State::On, "On"),
            (
                true,
                true,
                Some(word(Some(&missing))),
                State::NeedsAccess,
                "NOT RECORDING",
            ),
            (
                true,
                true,
                Some(word(Some("no network"))),
                State::NotRunning,
                "Installed",
            ),
            // It has not said anything yet.
            (true, true, Some(""), State::NotRunning, "Installed"),
            (true, false, Some("on"), State::NotRunning, "Installed"),
            (false, false, None, State::Off, "Off"),
            // The user quit the app. macOS says that it started such a one, and systemd that it did not.
            (true, true, Some("paused"), State::Paused, "Paused"),
            (true, false, Some("paused"), State::Paused, "Paused"),
            (false, false, Some("paused"), State::Off, "Off"),
        ] {
            let s = state(installed, started, said);
            assert_eq!(s, is);
            assert!(words(s).starts_with(in_words));
        }
        assert_eq!(serde_json::json!(State::NeedsAccess), "needs_access");
        // The next word takes the place of the last.
        let d = tempfile::tempdir().unwrap();
        let file = d.path().join("state");
        for (problem, word) in [(Some(missing.as_str()), "access"), (None, "on")] {
            say_at(&file, problem).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), word);
        }
    }

    #[test]
    fn a_newer_program_is_told_from_the_installed_one() {
        let d = tempfile::tempdir().unwrap();
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        std::fs::write(&a, "12").unwrap();
        for (text, is) in [("12", true), ("13", false), ("1", false)] {
            std::fs::write(&b, text).unwrap();
            assert_eq!(same(&a, &b).unwrap(), is);
        }
        assert!(same(&a, &d.path().join("none")).is_err());
    }

    #[test]
    fn on_macos_the_program_is_in_an_app_and_an_older_one_moves_there() {
        let to = program(System::MacOs);
        let app = app_of(&to).unwrap();
        assert_eq!(app.file_name().unwrap(), "Locksmith.app");
        assert!(app_of(&program(System::Linux)).is_none());
        let options = ["--agent".to_owned(), "x".to_owned()];
        let old = plist(Path::new(FORMER), &options).replace(BELONGS, "");
        let old = old.replace(AS_AN_APP, "");
        assert!(!old.contains("Associated"));
        assert_eq!(moved(&old, &to), plist(&to, &options));
        let new = plist(&to, &options);
        assert_eq!(moved(&new, &to), new);
    }

    #[cfg(unix)]
    #[test]
    fn the_app_is_copied_with_its_name_and_icon_and_nothing_else() {
        if !is_admin() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let from = d.path().join("a/Locksmith.app/Contents");
        for (name, text) in [
            ("MacOS/locksmith-agent-audit", "program"),
            ("Info.plist", APP_ID),
            ("Resources/icon.icns", "icon"),
            ("_CodeSignature/CodeResources", "seal"),
            ("Resources/other", "not ours"),
        ] {
            std::fs::create_dir_all(from.join(name).parent().unwrap()).unwrap();
            std::fs::write(from.join(name), text).unwrap();
        }
        let app = d.path().join("b/Locksmith.app");
        let to = app.join("Contents/MacOS/locksmith-agent-audit");
        let from_program = from.join("MacOS/locksmith-agent-audit");
        // Twice: the second one takes the place of the first.
        for text in ["program", "newer"] {
            std::fs::write(&from_program, text).unwrap();
            put_app(&from_program, &to, &app).unwrap();
            assert_eq!(std::fs::read_to_string(&to).unwrap(), text);
        }
        for name in APP_FILES {
            assert!(app.join("Contents").join(name).is_file(), "{name}");
        }
        assert!(!app.join("Contents/Resources/other").exists());
        let there = |p: &str| d.path().join("b").join(p).exists();
        assert!(!there("Locksmith.new") && !there("Locksmith.old"));

        // A link is not followed, and what was there stays.
        std::fs::remove_file(from.join("Resources/icon.icns")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", from.join("Resources/icon.icns")).unwrap();
        assert!(put_app(&from_program, &to, &app).is_err());
        assert_eq!(
            std::fs::read_to_string(app.join("Contents/Resources/icon.icns")).unwrap(),
            "icon"
        );

        // In the big app, whose name and icon are its own: only the program.
        std::fs::write(from.join("Info.plist"), "dev.locksmith.desktop").unwrap();
        put_app(&from_program, &to, &app).unwrap();
        assert!(to.is_file() && !app.join("Contents/Info.plist").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_running_program_is_replaced_and_a_failed_command_says_why() {
        let d = tempfile::tempdir().unwrap();
        let (from, to) = (d.path().join("a"), d.path().join("new/b"));
        std::fs::write(&from, "2").unwrap();
        // Only an administrator can give a file to root, and `install` asks for that first.
        assert_eq!(put(&from, &to).is_ok(), is_admin());
        if is_admin() {
            put(&from, &to).unwrap();
            assert_eq!(std::fs::read_to_string(&to).unwrap(), "2");
        }
        let e = run(&["ls".to_owned(), "/no/such/folder".to_owned()])
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("ls /no/such/folder: "), "{e}");
        assert!(run(&["no-such-program".to_owned()]).is_err());
    }
}
