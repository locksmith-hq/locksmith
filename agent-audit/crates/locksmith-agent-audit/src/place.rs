//! Where recordings are kept.
use crate::Fail;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Place {
    asked: Option<PathBuf>,
}

impl Place {
    pub fn new(to: Option<String>) -> Self {
        Self {
            asked: to
                .or_else(|| std::env::var("LOCKSMITH_RECORDINGS").ok())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
        }
    }

    /// The folder a person asked for, if they did.
    pub fn given(&self) -> Option<&Path> {
        self.asked.as_deref()
    }

    /// The folder only an administrator can open.
    pub fn recordings(&self) -> PathBuf {
        self.asked.clone().unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                "/Library/Application Support/Locksmith/recordings".into()
            } else if cfg!(windows) {
                PathBuf::from(
                    std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into()),
                )
                .join(r"Locksmith\recordings")
            } else {
                "/var/lib/locksmith/recordings".into()
            }
        })
    }

    /// Makes the folder. It must belong to an administrator, or the agent could swap a file in it.
    pub fn prepare(&self) -> Result<PathBuf, Fail> {
        let p = self.recordings();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt};
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&p)?;
            let m = std::fs::symlink_metadata(&p)?;
            if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                return Err(format!(
                    "{} must be a folder that only root can write in",
                    p.display()
                )
                .into());
            }
        }
        #[cfg(windows)]
        {
            // Any person of the computer may make a folder in `ProgramData`, so the one around it counts as well.
            if self.asked.is_none()
                && let Some(around) = p.parent()
            {
                crate::platform::own_folder(around)?;
            } else if let Some(around) = p.parent() {
                std::fs::create_dir_all(around)?;
            }
            crate::platform::own_folder(&p)?;
        }
        Ok(p)
    }

    /// Where a person's agents write their tool calls: hooks run without administrator rights.
    pub fn calls(&self, home: Option<&Path>) -> Option<PathBuf> {
        if let Some(a) = &self.asked {
            return Some(a.join("calls"));
        }
        let home = home.map(PathBuf::from).or_else(home_folder)?;
        Some(if cfg!(target_os = "macos") {
            home.join("Library/Application Support/Locksmith/calls")
        } else if cfg!(windows) {
            home.join(r"AppData\Local\Locksmith\calls")
        } else {
            home.join(".local/state/locksmith/calls")
        })
    }
}

/// The person's home. Under `sudo` it is the home of who asked, not root's.
pub fn home_folder() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(p) = crate::record::asked_by() {
        return Some(p.home);
    }
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_folder_somebody_else_can_write_in_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(
            Place::new(d.path().to_str().map(String::from))
                .prepare()
                .is_err()
        );
    }

    #[test]
    fn calls_are_kept_under_the_persons_own_home() {
        assert!(
            Place::new(None)
                .calls(Some(Path::new("/home/a")))
                .unwrap()
                .starts_with("/home/a")
        );
        assert_eq!(
            Place::new(Some("/r".into())).calls(None).unwrap(),
            Path::new("/r/calls")
        );
    }
}
