//! What the server has of each recording, for who asks.

use super::*;

/// Whether there is a copy of a recording on the server, in the order in which they make room for others.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Copy {
    /// All of it, or all that the server takes.
    There,
    /// None, and none is to come: no secret left in it, or this computer is not connected or was not then.
    None,
    /// The server is still to get lines of it.
    Waits,
}

/// How long each recording was when nothing of it was left to send, and what the server has of it. By folder, once a round
/// was finished.
type Arrived = BTreeMap<String, (u64, Copy)>;

pub(super) static ARRIVED: Mutex<BTreeMap<PathBuf, Arrived>> = Mutex::new(BTreeMap::new());

/// What this recorder deleted itself, also when that could not be written down.
pub(super) static OURS: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Whether it is known what the server has of the recordings in this folder.
pub fn knows(folder: &Path) -> bool {
    names(&ARRIVED).contains_key(folder)
}

/// What the server has of this recording, which is `size` long.
pub fn copy(server: Option<&Server>, file: &Path, size: u64) -> Copy {
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let folder = file.parent().unwrap_or(Path::new(""));
    if server.is_none_or(|s| *name < *s.since) {
        return Copy::None;
    }
    let all = names(&ARRIVED);
    let known = all.get(folder).and_then(|a| a.get(&*name));
    known.map_or(
        Copy::Waits,
        |(of, copy)| {
            if *of == size { *copy } else { Copy::Waits }
        },
    )
}

/// As if a round had ended with this.
#[cfg(test)]
pub fn knows_of(file: &Path, size: u64, copy: Copy) {
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    let mut all = names(&ARRIVED);
    let folder = all.entry(file.parent().unwrap().into()).or_default();
    folder.insert(name, (size, copy));
}

/// The recorder deletes this recording, to make room or because it is old. That is no change that the server is told of,
/// also not by the recorder that starts next. Only added to, a line at a time: more than one program may do so at once.
pub fn deleting(file: &Path) -> std::io::Result<()> {
    names(&OURS).insert(file.to_owned());
    let folder = file.parent().unwrap_or(Path::new(""));
    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let now = crate::hook::now() / 1_000_000_000;
    let list = folder.join(DELETED);
    if std::fs::metadata(&list).is_ok_and(|m| m.len() > MOST_DELETED) {
        // After a day nobody asks for them: see `Far::lost`.
        let recent = |l: &&str| {
            let at = l.split_once(' ').and_then(|(at, _)| at.parse::<u64>().ok());
            at.is_some_and(|at| now.saturating_sub(at) < 2 * DAY.as_secs())
        };
        let all = std::fs::read_to_string(&list)?;
        let all: Vec<_> = all.lines().filter(recent).collect();
        // Not the name that `starting_now` uses for the settings.
        let beside = folder.join(format!("{DELETED}.new"));
        let _ = std::fs::remove_file(&beside);
        agent_audit_core::store::create_private(&beside)?
            .write_all((all.join("\n") + "\n").as_bytes())?;
        std::fs::rename(&beside, &list)?;
    }
    let mut to = std::fs::OpenOptions::new();
    to.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut to, 0o600);
    // On a line of its own, whatever a full disk left of the last one.
    to.open(list)?
        .write_all(format!("\n{now} {name}\n").as_bytes())
}

/// Whether a line has what the person and the agent wrote to each other, which stays on this computer.
pub(super) fn has_words(line: &str) -> bool {
    (line.contains("\"do\":\"prompt\"") || line.contains("\"do\":\"reply\""))
        && serde_json::from_str::<Row>(line).map_or(true, |r| r.act.words().is_some())
}
