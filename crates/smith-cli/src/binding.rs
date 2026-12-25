//! `.locksmith.toml`: names the project, default environment and allowed keys. Never holds values.

use crate::Fail;
use ls_core::ExitCode;
use std::path::{Path, PathBuf};

pub use ls_redact::binding::{Binding, FILE, parse, secret_line};

/// Nearest binding walking up from `start` to the git root (or only `start` outside a repo).
pub fn find(start: &Path) -> Option<PathBuf> {
    let root = start
        .ancestors()
        .find(|d| d.join(".git").exists())
        .unwrap_or(start);
    start
        .ancestors()
        .take_while(|d| d.starts_with(root))
        .map(|d| d.join(FILE))
        .find(|f| f.is_file())
}

pub fn load(path: &Path) -> Result<(Binding, Vec<u8>), Fail> {
    let bytes = std::fs::read(path).map_err(|e| {
        Fail(
            ExitCode::Failure,
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    let b = parse(&bytes)
        .map_err(|e| Fail(ExitCode::Usage, format!("invalid {}: {e}", path.display())))?;
    Ok((b, bytes))
}

/// The binding of the current directory, if there is one, with the file's bytes.
pub fn bound() -> Result<Option<(Binding, Vec<u8>)>, Fail> {
    let cwd = std::env::current_dir()
        .map_err(|e| Fail(ExitCode::Failure, format!("no current dir: {e}")))?;
    find(&cwd).map(|p| load(&p)).transpose()
}

/// A new binding for `project`, whose name is a workspace's (letters, digits and dashes). `keys` are secrets of the
/// workspace, which only `smith run --server` reaches.
pub fn body(project: &str, keys: &[String]) -> String {
    let run = if keys.is_empty() {
        "`smith run` injects these keys."
    } else {
        "`smith run --server` gives a command access to these keys."
    };
    let new = format!(
        "# Names only. Never put secret values in this file.\n\
         # {run}\n\
         project = \"{project}\"\nenv = \"development\"\nkeys = []\n"
    );
    with_keys(&new, keys).unwrap_or(new)
}

/// `text` with every one of `names` in its `keys` list; comments and the rest stay as they are.
pub fn with_keys(text: &str, names: &[String]) -> Result<String, String> {
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|_| "not valid TOML".to_owned())?;
    let keys = doc
        .entry("keys")
        .or_insert(toml_edit::value(toml_edit::Array::new()))
        .as_array_mut()
        .ok_or("`keys` is not a list")?;
    for n in names {
        if !keys.iter().any(|k| k.as_str() == Some(n)) {
            keys.push(n.as_str());
        }
    }
    Ok(doc.to_string())
}

/// `smith init --binding-only`: writes a binding for `dir` using the vault's default project.
pub fn init(dir: &Path) -> Result<PathBuf, Fail> {
    let f = dir.join(FILE);
    let body = body("default", &[]);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&f)
        .map_err(|e| {
            Fail(
                ExitCode::Failure,
                format!("cannot create {}: {e}", f.display()),
            )
        })?;
    std::io::Write::write_all(&mut file, body.as_bytes())
        .map_err(|e| Fail(ExitCode::Failure, e.to_string()))?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_added_once_and_the_file_is_kept() {
        let names = ["A".to_owned(), "B.C".to_owned()];
        assert_eq!(parse(body("shop", &names).as_bytes()).unwrap().keys, names);
        let old = "# mine\nkeys = [\"A\"] # note\n\n[git]\nrepos = []\n";
        assert_eq!(
            with_keys(old, &names).unwrap(),
            "# mine\nkeys = [\"A\", \"B.C\"] # note\n\n[git]\nrepos = []\n"
        );
        // No `keys` yet: it must land above the tables, not inside one.
        let b = parse(with_keys("[git]\nrepos = []\n", &names).unwrap().as_bytes()).unwrap();
        assert_eq!(b.keys, names);
        assert!(with_keys("keys = 1\n", &names).is_err());
    }

    #[test]
    fn finds_up_to_git_root_only() {
        let t = std::env::temp_dir().join(format!("smith-bind-{}", std::process::id()));
        let sub = t.join("repo/a/b");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(t.join(FILE), "").unwrap(); // above the git root: must be ignored
        assert_eq!(find(&sub), None);
        std::fs::create_dir_all(t.join("repo/.git")).unwrap();
        assert_eq!(find(&sub), None);
        std::fs::write(t.join("repo").join(FILE), "").unwrap();
        assert_eq!(find(&sub), Some(t.join("repo").join(FILE)));
        std::fs::remove_dir_all(&t).unwrap();
    }
}
