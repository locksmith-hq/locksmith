//! The files the user had scanned in folders the app does not look in: their paths, in the app's config folder. The
//! system asked the user when the first one was read, so later the app reads these files, and only these, by itself.

use std::io::Write;
use std::path::{Path, PathBuf};

const FILE: &str = "scanned-files.json";

#[derive(Default)]
pub struct Followed {
    /// Where the list is kept.
    file: Option<PathBuf>,
    paths: Vec<PathBuf>,
}

impl Followed {
    pub fn at(config_dir: &Path) -> Self {
        let file = config_dir.join(FILE);
        let paths = std::fs::read(&file)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        Self {
            file: Some(file),
            paths,
        }
    }

    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    pub fn add(&mut self, path: &Path) -> std::io::Result<()> {
        if self.paths.iter().any(|p| p == path) {
            return Ok(());
        }
        self.paths.push(path.to_owned());
        self.save()
    }

    /// Takes files that are gone off the list.
    pub fn drop_deleted(&mut self) -> std::io::Result<()> {
        let before = self.paths.len();
        self.paths.retain(|p| !is_gone(p));
        if self.paths.len() == before {
            return Ok(());
        }
        self.save()
    }

    fn save(&self) -> std::io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(file)?.write_all(&serde_json::to_vec(&self.paths)?)
    }
}

/// The file is not there, which is not the same as the system keeping it from the app.
pub fn is_gone(path: &Path) -> bool {
    std::fs::metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}
