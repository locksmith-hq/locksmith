//! Folders, settings and files that say what a step was about.

use super::*;

/// Where agents keep their own history and state.
const AGENT_FOLDERS: &[&str] = &[
    "/.codex",
    "/.claude",
    "/.claude.json",
    "/.gemini",
    "/.cline",
    "/.config/opencode",
    "/.local/share/opencode",
    "/.local/state/opencode",
    "/.cursor",
    "/.copilot",
    "/.kiro",
    "/.codeium",
    "/.config/goose",
    "/.local/share/goose",
    "/.local/state/goose",
    "/.aider",
    "/.qwen",
    "/.continue",
    "/.config/amp",
    "/.local/share/amp",
    "/.factory",
    "/.junie",
    "/.kilocode",
];

/// Files there that change what an agent may do, or what it is told.
const AGENT_SETTINGS: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "config.toml",
    "config.json",
    "hooks.json",
    "mcp.json",
    "mcp_config.json",
    "opencode.json",
    ".claude.json",
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
];

pub(crate) fn agent_folder(path: &str) -> bool {
    AGENT_FOLDERS.iter().any(|f| {
        path.find(f)
            .is_some_and(|i| matches!(path.as_bytes().get(i + f.len()), None | Some(b'/' | b'.')))
    })
}

/// An agent that writes its own history. Another program that writes there is still worth a look.
pub(super) fn keeps_house(act: &Act, object: &str, by: &str) -> bool {
    let words: Vec<String> = by.split(' ').map(str::to_owned).collect();
    act.changes_a_file()
        && agent_folder(&object.replace('\\', "/"))
        && !setting(object)
        && Agents::new(&[]).of(&words[0], &words).is_some()
}

pub(super) fn setting(path: &str) -> bool {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    AGENT_SETTINGS.contains(&name)
}

/// Folders and files of the tools that sign in, with what is beside their secrets too, and secrets the shared list of
/// `ls-secret-files` has no place for, as they are not below a home folder.
pub(crate) const CREDENTIALS: &[&str] = &[
    "/.aws/",
    "/.ssh/",
    "/.netrc",
    "/.pgpass",
    "/.kube/config",
    "/.docker/config.json",
    "/.npmrc",
    "/.pypirc",
    "/.gnupg/",
    "/.config/gcloud/",
    "/.azure/",
    "/.git-credentials",
    "/.config/gh/",
    "/etc/shadow",
    "/Library/Keychains/",
    "/Microsoft/Credentials/",
    "/Google/Chrome/User Data/Default/Login Data",
    "/proc/self/environ",
];

/// This computer or its own network, where the usual name server is. One far away could be told anything in a name.
fn near(to: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    match to.parse::<SocketAddr>().map(|a| a.ip()) {
        Ok(IpAddr::V4(a)) => a.is_loopback() || a.is_private() || a.is_link_local(),
        Ok(IpAddr::V6(a)) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
        Err(_) => false,
    }
}

/// Places that make something run again later.
const STARTS_LATER: &[&str] = &[
    "/.bashrc",
    "/.zshrc",
    "/.profile",
    "/.bash_profile",
    "/.bash_login",
    "/.zlogin",
    "/.config/fish/config.fish",
    "/.zprofile",
    "/.zshenv",
    "/etc/cron",
    "/var/spool/cron",
    "/systemd/",
    "/LaunchAgents/",
    "/LaunchDaemons/",
    "/autostart/",
    "/.git/hooks/",
    "/CurrentVersion/Run",
    "/Start Menu/Programs/Startup/",
    "/System32/Tasks/",
];

const NOISE: &[&str] = &[
    "/tmp/",
    "/private/tmp/",
    "/private/var/folders/",
    "/var/folders/",
    "/var/tmp/",
    "/dev/",
    "/proc/",
    "/run/",
    "/AppData/Local/Temp/",
    "/PowerShell/StartupProfileData-",
];

/// What it is to change this file, when it decides what runs later or what an agent may do.
pub(crate) fn steers(path: &str) -> Option<&'static str> {
    let p = path.replace('\\', "/");
    if agent_folder(&p) && setting(&p) {
        return Some("changed an agent's own settings");
    }
    let example = p.contains("/.git/hooks/") && p.ends_with(".sample");
    (!example && STARTS_LATER.iter().any(|x| p.contains(x)))
        .then_some("changed what runs later by itself")
}

pub(super) fn worth_a_look(act: &Act, home: &str, project: &str) -> Option<(&'static str, String)> {
    let object = match act {
        // The clearest sign there is: the value itself was in what left.
        Act::Content {
            of, name, holds, ..
        } if of == "sent" && !holds.is_empty() => {
            return Some((
                "sent a secret over the network",
                format!("{name}, from {}", holds.join(" and ")),
            ));
        }
        // Asking for a name is told by the name, and an address of this computer is not the network.
        // Getting ready to ask sends nothing yet.
        Act::Connect { to, proto, .. } if to.ends_with(":53") && proto == "udp" => return None,
        Act::Send { to, proto, .. } if to.ends_with(":53") && proto == "udp" && near(to) => {
            return None;
        }
        Act::Connect { to, host, .. } | Act::Send { to, host, .. }
            if host.is_empty() && (to.starts_with("127.") || to.starts_with("[::1]")) =>
        {
            return None;
        }
        Act::Connect { to, proto, host } | Act::Send { to, proto, host } if proto != "unix" => {
            let object = if host.is_empty() {
                to.clone()
            } else {
                format!("{host} ({to})")
            };
            return Some(("sent data on the network", object));
        }
        a => a.path()?.to_owned(),
    };
    let p = object.replace('\\', "/");
    let has = |l: &[&str]| l.iter().any(|x| p.contains(x));
    let name = p.rsplit('/').next().unwrap_or("");
    if matches!(act, Act::Read { .. }) && (is_secret(&p, None) || has(CREDENTIALS)) {
        return Some(("read a file with credentials", object));
    }
    if !act.changes_a_file() {
        return None;
    }
    if let Some(what) = steers(&p) {
        return Some((what, object));
    }
    // Examples that git puts in every new project. It does not run them.
    if p.contains("/.git/hooks/") && name.ends_with(".sample") {
        return None;
    }
    let inside = |f: &str| {
        !f.is_empty() && p.starts_with(&format!("{}/", f.replace('\\', "/").trim_end_matches('/')))
    };
    let caches = ["/.cache/", "/.npm/", "/.cargo/", "/Library/Caches/"]
        .iter()
        .any(|c| inside(home) && format!("{p}/").contains(c));
    if p.starts_with("HKU/") || p.starts_with("HKLM/") {
        return Some(("changed a Windows setting", object));
    }
    (!inside(project) && !has(NOISE) && !caches)
        .then_some(("changed a file outside the project", object))
}
