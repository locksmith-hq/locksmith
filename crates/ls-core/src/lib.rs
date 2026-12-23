//! Core types and config paths shared by every Locksmith binary.

use std::path::PathBuf;

/// Stable process exit codes (spec: cli-core "Stable exit codes").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    Failure = 1,
    Usage = 2,
    Blocked = 3,
    Locked = 4,
    NotFound = 5,
}

/// Root for config and data. `LOCKSMITH_HOME` overrides it (tests, portable installs).
/// Windows: `%APPDATA%\Locksmith`. Owner-only permissions live in `ls_platform::fs`.
pub fn config_dir() -> PathBuf {
    if let Some(h) = std::env::var_os("LOCKSMITH_HOME") {
        return PathBuf::from(h);
    }
    #[cfg(windows)]
    if let Some(a) = std::env::var_os("APPDATA") {
        return PathBuf::from(a).join("Locksmith");
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    return home.join("Library/Application Support/Locksmith");
    #[cfg(not(target_os = "macos"))]
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME") {
        PathBuf::from(x).join("locksmith")
    } else {
        home.join(".config/locksmith")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prints the folder in a child process with its own environment (the workspace forbids `unsafe`, which `set_var`
    /// needs). Ignored so it only runs through the test below.
    #[test]
    #[ignore = "child process of the_config_folder_follows_the_environment"]
    fn print_config_dir() {
        println!("\ndir={}", config_dir().display());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn the_config_folder_follows_the_environment() {
        let dir = |env: &[(&str, &str)]| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args([
                "--exact",
                "tests::print_config_dir",
                "--ignored",
                "--nocapture",
            ]);
            for k in ["LOCKSMITH_HOME", "XDG_CONFIG_HOME", "HOME", "APPDATA"] {
                c.env_remove(k);
            }
            let out = c.envs(env.iter().copied()).output().unwrap();
            let out = String::from_utf8(out.stdout).unwrap();
            out.lines()
                .find_map(|l| l.strip_prefix("dir="))
                .unwrap()
                .to_owned()
        };
        assert_eq!(dir(&[("HOME", "/home/a")]), "/home/a/.config/locksmith");
        let xdg = [("HOME", "/home/a"), ("XDG_CONFIG_HOME", "/x")];
        assert_eq!(dir(&xdg), "/x/locksmith");
        // The override is the folder itself, whatever else is set.
        let all = [("LOCKSMITH_HOME", "/lh"), xdg[0], xdg[1]];
        assert_eq!(dir(&all), "/lh");
        // `APPDATA` means something on Windows only.
        assert_eq!(
            dir(&[("HOME", "/home/a"), ("APPDATA", "/w")]),
            "/home/a/.config/locksmith"
        );
    }
}
