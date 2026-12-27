//! What the app remembers of findings between two starts: small files in Locksmith's config folder that only the user
//! can read. They hold paths, names and times, never a key or anything made from one.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::io::Write;
use std::path::{Path, PathBuf};

/// A value and the file it is kept in; without a file it lasts as long as the app.
#[derive(Default)]
pub struct Kept<T> {
    file: Option<PathBuf>,
    pub value: T,
}

impl<T: Default + Serialize + DeserializeOwned> Kept<T> {
    /// A file that is missing or broken is an empty one.
    pub fn at(config_dir: &Path, name: &str) -> Self {
        let file = config_dir.join(name);
        let value = std::fs::read(&file)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default();
        Self {
            file: Some(file),
            value,
        }
    }

    /// Written beside the file and put in its place, so a crash leaves the old one or the new one.
    pub fn save(&self) -> std::io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let beside = file.with_extension("tmp");
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        o.open(&beside)?
            .write_all(&serde_json::to_vec(&self.value)?)?;
        std::fs::rename(beside, file)
    }
}
