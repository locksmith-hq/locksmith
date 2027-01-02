//! `locksmith-agent-audit`: records what AI agents do on this computer.
//!
//! - `run -- <command>` records one agent, whatever it is built with.
//! - `watch` records every agent that starts, and `install` makes that permanent.
//! - `hook <agent> <event>` is what an agent calls before and after each tool, and `hooks install` sets it up.
//! - `connect` also keeps the recordings on the server, where nobody on this computer can change them.
//! - `show`, `why`, `look` and `check` read a recording.
//!
//! Recording needs administrator rights: without them an agent could stop the recorder or change what it wrote.
#[cfg(unix)]
mod asked;
pub mod beside;
pub mod hook;
#[cfg(unix)]
mod index;
#[cfg(unix)]
mod late;
#[cfg(any(test, target_os = "macos"))]
mod leave;
#[cfg(any(test, target_os = "macos"))]
mod lines;
#[cfg(unix)]
mod local;
#[cfg(target_os = "macos")]
mod ours;
mod pack;
pub mod place;
#[cfg(unix)]
mod quit;
mod read;
pub mod record;
#[cfg(any(test, target_os = "macos"))]
mod renew;
#[cfg(target_os = "linux")]
mod required;
mod safe;
#[cfg(windows)]
mod scm;
mod send;
pub mod service;
#[cfg(target_os = "linux")]
pub mod start;
#[cfg(any(test, not(target_os = "linux")))]
mod whole;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
pub mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

use beside::{Beside, Given};
use std::process::ExitCode;

/// What went wrong, in words for the person.
pub type Fail = Box<dyn std::error::Error>;

const HELP: &str = "\
Records what AI agents do on this computer.

Record (needs administrator rights):
  locksmith-agent-audit run [--name NAME] -- COMMAND...   record one agent, whatever it is built with
  locksmith-agent-audit watch [--agent NAME]...           record every known agent that starts, and these
  locksmith-agent-audit install [--agent NAME]...         do that from now on, also after a restart
  locksmith-agent-audit update                            replace the installed one with this one
  locksmith-agent-audit uninstall                         stop doing it; recordings stay
  locksmith-agent-audit status                            whether that is on
  locksmith-agent-audit after-quit stop|keep              whether it ends when the user quits the Locksmith app
  With run, watch, install and start:
    --names-only      only names, commands and addresses, not what files and connections held
    --days N          delete recordings after N days (30)
    --megabytes N     delete the oldest when all take more than this (2048)

Cloud agents, build machines, containers and servers that nobody sets up by hand (Linux):
  locksmith-agent-audit start https://SERVER              join, install and record; also again at every start
    --key-from FILE   the enrollment key is the first line of this file; or LOCKSMITH_AGENT_AUDIT_KEY
    --name NAME       how the server lists this machine
    --short-lived     it is thrown away after its work, so its silence is no alert
    --foreground      go on recording in this program, for a container that does only that
    --lasting         it stays, so its silence is one. Without either, the machine is looked at

  locksmith-agent-audit required AGENT                    what an agent's hook before each tool asks, where it may only
                                                          work while it is recorded: refuses the tool otherwise

Also keep recordings on the server, where nobody on this computer can change them:
  locksmith-agent-audit connect https://SERVER            asks for this computer's token
  locksmith-agent-audit setup https://SERVER              connect and install in one step
  locksmith-agent-audit disconnect                        what was sent stays there
  locksmith-agent-audit send                              send now what did not arrive yet
  With connect and setup, for another program to use:
    --token-from FILE the token is the first line of this file
  With install and uninstall:
    --disconnect      also disconnect

Let agents say which tool call each action belongs to:
  locksmith-agent-audit hooks install AGENT [--project FOLDER]
  locksmith-agent-audit hooks list

Read a recording (a file, or nothing for the latest):
  locksmith-agent-audit list
  locksmith-agent-audit show [FILE]                       what each tool call did
  locksmith-agent-audit why TEXT [FILE]                   what led to a change of a file, or to a connection
  locksmith-agent-audit look [FILE]                       what happened that the agent did not say
  locksmith-agent-audit check [FILE]                      whether the file was changed

Add --json to status and the commands that read, for another program to use.
Folder for recordings: --to FOLDER, or LOCKSMITH_RECORDINGS.
";

/// The program, with what this build adds to it.
pub fn main(more: &dyn Beside) -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(args, more) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("locksmith-agent-audit: {e}");
            ExitCode::FAILURE
        }
    }
}

/// One command line, without the name of the program.
pub fn run(mut args: Vec<String>, more: &dyn Beside) -> Result<ExitCode, Fail> {
    let command = args.iter().position(|a| a == "--").map(|i| {
        let c = args.split_off(i);
        c[1..].to_vec()
    });
    let mut option = |name: &str| -> Result<Vec<String>, Fail> {
        let mut out = vec![];
        while let Some(i) = args.iter().position(|a| a == name) {
            args.remove(i);
            if i >= args.len() {
                return Err(format!("{name} needs a value").into());
            }
            out.push(args.remove(i));
        }
        Ok(out)
    };
    let token = option("--token-from")?.pop().map(std::path::PathBuf::from);
    #[cfg(target_os = "linux")]
    let key = option("--key-from")?.pop().map(std::path::PathBuf::from);
    let (to, agents, name, project) = (
        option("--to")?.pop(),
        option("--agent")?,
        option("--name")?.pop(),
        option("--project")?.pop(),
    );
    if let Some(a) = agents
        .iter()
        .find(|a| a.is_empty() || a.len() >= agent_audit_core::agents::NAME_MAX)
    {
        return Err(format!(
            "an agent's name has 1 to {} characters: {a}",
            agent_audit_core::agents::NAME_MAX - 1
        )
        .into());
    }
    let number = |v: Option<String>, name: &str, usual: u64| match v {
        None => Ok(usual),
        Some(v) => match v.parse() {
            Ok(n @ 1..=1_000_000) => Ok(n),
            _ => Err(Fail::from(format!("{name} needs a number above 0"))),
        },
    };
    let usual = record::Keep::default();
    let days = number(option("--days")?.pop(), "--days", usual.days)?;
    let megabytes = option("--megabytes")?.pop();
    let megabytes = number(megabytes, "--megabytes", usual.megabytes)?;
    let mut switch = |name: &str| {
        let i = args.iter().position(|a| a == name);
        i.map(|i| args.remove(i)).is_some()
    };
    let as_data = switch("--json");
    let forget = switch("--disconnect");
    #[cfg(target_os = "linux")]
    let foreground = switch("--foreground");
    #[cfg(target_os = "linux")]
    let short_lived = match (switch("--short-lived"), switch("--lasting")) {
        (true, true) => return Err("it is either --short-lived or --lasting".into()),
        (false, false) => None,
        (short, _) => Some(short),
    };
    let switches: Vec<&'static str> = more
        .switches()
        .iter()
        .copied()
        .filter(|s| switch(s))
        .collect();
    let keep = record::Keep {
        contents: !switch("--names-only"),
        days,
        megabytes,
    };
    let place = place::Place::new(to);
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let given = Given {
        place: &place,
        agents: &agents,
        switches: &switches,
        as_data,
    };
    // `show | head` ends quietly. What sends must not: `curl` may close its input early.
    #[cfg(unix)]
    if let Some(&("list" | "show" | "why" | "look" | "check" | "status" | "help")) = words.first() {
        // SAFETY: only sets the usual answer to a signal, for this process.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    }
    match (words.as_slice(), command) {
        (["run"], Some(c)) if !c.is_empty() => record::run(&place, name, &c, keep),
        #[cfg(windows)]
        (["watch"], None) => {
            let (place, agents) = (place.clone(), agents.clone());
            scm::work(Box::new(move || record::watch(&place, &agents, keep)))
        }
        #[cfg(not(windows))]
        (["watch"], None) => record::watch(&place, &agents, keep),
        // Started by `run`, with administrator rights.
        (["attach", pid, agent], None) => record::attach(&place, pid.parse()?, agent, keep),
        #[cfg(unix)]
        (["held"], Some(c)) if !c.is_empty() => platform::held(&c),
        #[cfg(target_os = "linux")]
        (["start"] | ["start", _], None) => {
            let choice = start::Choice {
                url: words.get(1).copied(),
                key: key.as_deref(),
                name,
                short_lived,
                foreground,
                agents: &agents,
                keep,
            };
            more.before_start(&given, foreground)?;
            start::start(&place, choice)?;
            more.recording(&given).map(done)
        }
        #[cfg(target_os = "linux")]
        (["required", agent], None) => required::answer(&given, agent, more),
        // Started by `start`, where there is no service manager.
        #[cfg(target_os = "linux")]
        (["keep"], None) => {
            let mut options = keep.options();
            options.extend(agents.iter().flat_map(|a| ["--agent".into(), a.clone()]));
            start::keep(&place, &options, more)
        }
        (["install"], None) => {
            if forget {
                // It may not have been connected.
                let _ = send::disconnect(&place);
            }
            service::install(&place, &agents, keep)?;
            too(more, &given);
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(unix)]
        (["after-quit", what @ ("stop" | "keep")], None) => {
            service::after_quit(&place, *what == "stop").map(done)
        }
        (["status"], None) => service::status(&place, as_data).map(done),
        (["connect", url], None) => send::connect(&place, url, token.as_deref()).map(done),
        (["setup", url], None) => {
            service::setup(&place, url, token.as_deref(), keep, more)?;
            too(more, &given);
            Ok(ExitCode::SUCCESS)
        }
        (["update"], None) => service::update(more).map(done),
        (["disconnect"], None) => send::disconnect(&place).map(done),
        (["send"], None) => send::now(&place).map(done),
        (["uninstall"], None) => {
            let gone = service::uninstall(&place, more);
            if forget {
                // It may not have been connected.
                let _ = send::disconnect(&place);
            }
            gone.map(done)
        }
        (["hook", agent, event], None) => {
            if let Err(e) = record::become_who_asked() {
                eprintln!("locksmith-agent-audit: {e}");
            }
            hook::called(&place, agent, event);
            Ok(ExitCode::SUCCESS)
        }
        (["hooks", "list"], None) => {
            hook::list();
            Ok(ExitCode::SUCCESS)
        }
        (["hooks", "install", agent], None) => {
            record::become_who_asked()?;
            hook::install(agent, project.as_deref()).map(done)
        }
        (["list"], None) => read::list(&place, as_data).map(done),
        (["show"], None) => read::show(&place, None, as_data).map(done),
        (["show", f], None) => read::show(&place, Some(f), as_data).map(done),
        (["why", text], None) => read::why(&place, text, None, as_data).map(done),
        (["why", text, f], None) => read::why(&place, text, Some(f), as_data).map(done),
        (["look"], None) => read::look(&place, None, project.as_deref(), as_data).map(done),
        (["look", f], None) => read::look(&place, Some(f), project.as_deref(), as_data).map(done),
        (["check"], None) => read::check(&place, None, as_data),
        (["check", f], None) => read::check(&place, Some(f), as_data),
        (["help" | "--help" | "-h"], None) => {
            print!("{HELP}{}", more.help());
            Ok(ExitCode::SUCCESS)
        }
        (["--version"], None) => {
            println!("locksmith-agent-audit {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        (words, None) if let Some(done) = more.command(&given, words) => done,
        _ => {
            eprint!("{HELP}{}", more.help());
            Ok(ExitCode::from(2))
        }
    }
}

/// The recorder stays when what is added does not work, and whoever asked hears why.
fn too(more: &dyn Beside, given: &Given<'_>) {
    if let Err(e) = more.recording(given) {
        eprintln!("locksmith-agent-audit: {e}");
    }
}

fn done(_: ()) -> ExitCode {
    ExitCode::SUCCESS
}
