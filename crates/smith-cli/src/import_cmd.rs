//! `smith import dotenv` and the `.env` step of `smith init`: a file's values go to a workspace, each encrypted here
//! for its environment. The file is deleted only when the workspace has every one of them.

use std::collections::BTreeMap;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};

use clap::Args;
use ls_core::ExitCode;
use ls_crypto::SecretBytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::input::{self, Opts};
use crate::server_cmd::{self, Api};
use crate::transfer::{
    Item, Place, State, compare, lines, locate, make_places, refuse_names, send, slug, verify,
};
use crate::{Fail, binding, dotenv, util};

#[derive(Args)]
pub struct DotenvArgs {
    file: PathBuf,
    /// The workspace's id (`org_…`), when you are in more than one.
    #[arg(long, value_name = "ID")]
    org: Option<String>,
    /// The workspace's project (default: the one in .locksmith.toml, else the folder's name).
    #[arg(short, long)]
    project: Option<String>,
    /// The project's environment (default: the one in .locksmith.toml, else development).
    #[arg(short, long)]
    env: Option<String>,
    /// Where the workspace already has a secret of that name, add the file's value as its new version.
    #[arg(long)]
    new_version: bool,
    /// Show what would be imported, and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Delete the file without asking, once the workspace has every value in it.
    #[arg(long, conflicts_with = "keep")]
    yes: bool,
    /// Keep the file without asking.
    #[arg(long)]
    keep: bool,
}

/// A file as it was read.
pub struct Source {
    path: PathBuf,
    text: Zeroizing<String>,
    stamp: Option<String>,
    pub entries: Vec<(String, SecretBytes)>,
}

/// Which file this is and when it last changed: another one after any edit. Nothing in it comes from the contents but
/// their length.
fn stamp(f: &std::fs::File) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let m = f.metadata().ok()?;
        Some(format!(
            "{}:{}:{}:{}.{}",
            m.dev(),
            m.ino(),
            m.size(),
            m.ctime(),
            m.ctime_nsec()
        ))
    }
    // Without one an interrupted import starts over.
    #[cfg(not(unix))]
    {
        let _ = f;
        None
    }
}

/// The names this computer gave its writes of one file to one environment, kept until the file is deleted: an import
/// that was interrupted, or that waits for an approval, goes on where it was. They count only while the file is
/// unchanged, so what was saved before an edit never stands for the new value.
#[derive(Serialize, Deserialize)]
struct Started {
    stamp: String,
    /// By the key in the file. No value, and nothing made from one.
    writes: BTreeMap<String, String>,
}

/// A file's entries on their way to one environment.
pub struct Import {
    file: PathBuf,
    text: Zeroizing<String>,
    stamp: Option<String>,
    /// Where `Started` is kept, once the workspace is known.
    started: Option<PathBuf>,
    values: Vec<Option<SecretBytes>>,
    places: Vec<Place>,
    items: Vec<Item>,
}

/// The project a folder's secrets go to when nothing names one: `My App` is `my-app`.
pub fn project_of(dir: &Path) -> String {
    let name = dir.file_name().unwrap_or_default().to_string_lossy();
    match slug(&name) {
        s if s.is_empty() => "default".to_owned(),
        s => s,
    }
}

pub fn read(file: &Path) -> Result<Source, Fail> {
    let io = |e: std::io::Error| {
        Fail(
            ExitCode::Failure,
            format!("cannot read {}: {e}", file.display()),
        )
    };
    let mut f = std::fs::File::open(file).map_err(io)?;
    // Before the text: an edit in between makes the stamp an old one, which counts for nothing.
    let stamp = stamp(&f);
    let mut text = Zeroizing::new(String::new());
    f.read_to_string(&mut text).map_err(io)?;
    let entries = dotenv::parse(&text)
        .map_err(|m| Fail(ExitCode::Usage, format!("{}: {m}", file.display())))?;
    Ok(Source {
        path: file.to_owned(),
        text,
        stamp,
        entries,
    })
}

impl Import {
    /// Names every write at random: the file has no versions, and a name made from a value would say something of it.
    pub fn new(source: Source, project: &str, env: &str) -> Self {
        let Source {
            path: file,
            text,
            stamp,
            entries,
        } = source;
        let from = file.file_name().unwrap_or_default().to_string_lossy();
        let (mut values, mut items) = (Vec::new(), Vec::new());
        for (name, value) in entries {
            let client_ref = format!("env:{}", ls_connector::random_name());
            items.push(Item::new(from.clone().into_owned(), &name, client_ref, 0));
            values.push(Some(value));
        }
        refuse_names(
            &mut items,
            "another key of the file gets the same name there",
        );
        drop(from);
        Self {
            file,
            text,
            stamp,
            started: None,
            values,
            places: vec![Place::new(project.to_owned(), env.to_owned())],
            items,
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// `project/environment` of the workspace.
    pub fn to(&self) -> String {
        let p = &self.places[0];
        format!("{}/{}", util::plain(&p.project), util::plain(&p.env))
    }

    pub fn target(&self) -> (&str, &str) {
        (&self.places[0].project, &self.places[0].env)
    }

    /// The secrets' names in the workspace.
    pub fn names(&self) -> Vec<String> {
        self.items.iter().map(|i| i.name.clone()).collect()
    }

    /// Asks the workspace what it has already.
    pub fn plan(&mut self, api: &mut Api, new_version: bool) -> Result<(), Fail> {
        self.go_on(api);
        locate(api, &mut self.places)?;
        compare(api, &self.places, &mut self.items, new_version)
    }

    /// Takes over the names of an earlier import of the same, unchanged file to the same place.
    fn go_on(&mut self, api: &Api) {
        let (project, env) = self.target();
        let file = self
            .file
            .canonicalize()
            .unwrap_or_else(|_| self.file.clone());
        let place = json!([api.server(), api.org, project, env, file.to_string_lossy()]);
        let id = ls_connector::body_sha256(place.to_string().as_bytes());
        let path = ls_core::config_dir().join(format!("import-{}.json", &id[..16]));
        let before: Option<Started> =
            (std::fs::read(&path).ok()).and_then(|b| serde_json::from_slice(&b).ok());
        if let Some(b) = before.filter(|b| Some(&b.stamp) == self.stamp.as_ref()) {
            for i in &mut self.items {
                if let Some(name) = b.writes.get(&i.label) {
                    i.client_ref.clone_from(name);
                }
            }
        }
        self.started = Some(path);
    }

    /// Keeps the names of the writes, before the first of them is sent.
    fn remember(&self) -> Result<(), Fail> {
        let (Some(path), Some(stamp)) = (&self.started, &self.stamp) else {
            return Ok(());
        };
        let writes = (self.items.iter())
            .map(|i| (i.label.clone(), i.client_ref.clone()))
            .collect();
        let doc = serde_json::to_vec(&Started {
            stamp: stamp.clone(),
            writes,
        })
        .expect("names are JSON");
        ls_platform::fs::ensure_private_dir(&ls_core::config_dir())
            .and_then(|()| {
                ls_platform::fs::PrivateFile::new()
                    .truncate(true)
                    .open(path)
            })
            .and_then(|mut f| f.write_all(&doc))
            .map_err(|e| {
                Fail(
                    ExitCode::Failure,
                    format!("cannot write {}: {e}", path.display()),
                )
            })
    }

    pub fn lines(&self, done: bool) -> Vec<String> {
        lines(&self.places, &self.items, done)
    }

    pub fn send(&mut self, api: &mut Api) -> Result<(), Fail> {
        self.remember()?;
        let values = &mut self.values;
        let (places, items) = (&mut self.places, &mut self.items);
        let sent = make_places(api, places, items).and_then(|()| {
            let value = |n: usize| {
                (values[n].take())
                    .ok_or_else(|| Fail(ExitCode::Failure, "a value was sent already".into()))
            };
            send(api, places, items, value, |_| Ok(()))
        });
        sent.map_err(|Fail(code, why)| {
            Fail(
                code,
                format!(
                    "{why}. {} of {} secret(s) were saved; {} is unchanged",
                    self.saved(),
                    self.len(),
                    self.file.display()
                ),
            )
        })
    }

    pub fn saved(&self) -> usize {
        let there = |i: &&Item| matches!(i.state, State::Moved(_));
        self.items.iter().filter(there).count()
    }

    pub fn whole(&self) -> bool {
        self.saved() == self.len()
    }

    /// Deletes the file, once the server has confirmed each of its values and if it is still the file that was read.
    pub fn delete_file(&mut self, api: &mut Api) -> Result<(), Fail> {
        verify(api, &self.places, &mut self.items)?;
        let now = std::fs::read(&self.file).map(Zeroizing::new);
        if !now.is_ok_and(|now| *now == self.text.as_bytes()) {
            return Err(Fail(
                ExitCode::Failure,
                format!(
                    "{} changed during the import, so it was not deleted: run the command again",
                    self.file.display()
                ),
            ));
        }
        std::fs::remove_file(&self.file).map_err(|e| {
            Fail(
                ExitCode::Failure,
                format!("imported, but cannot delete {}: {e}", self.file.display()),
            )
        })?;
        if let Some(path) = &self.started {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }

    fn report(&self, deleted: bool) -> Value {
        let (project, env) = self.target();
        let secrets: Vec<Value> = (self.items.iter())
            .map(|i| {
                json!({
                    "name": i.label, "to_name": i.name, "state": i.state.slug(),
                    "version": match i.state { State::Moved(v) => Some(v), _ => None },
                    "reason": match i.state { State::Refused(why) => Some(why), _ => None },
                })
            })
            .collect();
        json!({ "imported": self.saved(), "project": project, "environment": env, "secrets": secrets,
                "file_deleted": deleted })
    }
}

/// The project and environment: what was asked for, else the binding's, else the folder's name and `development`.
fn target(a: &DotenvArgs) -> Result<(String, String), Fail> {
    let bound = binding::bound()?.map(|(b, _)| b);
    let project = match (&a.project, bound.as_ref().and_then(|b| b.project.clone())) {
        (Some(p), _) => p.clone(),
        (None, Some(p)) => p,
        (None, None) => {
            let cwd = std::env::current_dir()
                .map_err(|e| Fail(ExitCode::Failure, format!("no current dir: {e}")))?;
            let root = cwd.ancestors().find(|d| d.join(".git").exists());
            project_of(root.unwrap_or(&cwd))
        }
    };
    let env = (a.env.clone())
        .or_else(|| bound?.env)
        .unwrap_or_else(|| "development".to_owned());
    Ok((project, env))
}

pub fn run(o: &Opts, a: DotenvArgs) -> Result<(), Fail> {
    let source = read(&a.file)?;
    if source.entries.is_empty() {
        return Err(Fail(
            ExitCode::Usage,
            format!("{} contains no entries", a.file.display()),
        ));
    }
    let (project, env) = target(&a)?;
    let mut api = server_cmd::as_user(a.org.as_deref(), "")?;
    let mut import = Import::new(source, &project, &env);
    import.plan(&mut api, a.new_version)?;
    if a.dry_run {
        let mut text = import.lines(false);
        text.push("Nothing was changed.".to_owned());
        util::answer(o.json, &text.join("\n"), import.report(false));
        return Ok(());
    }
    import.send(&mut api)?;

    let whole = import.whole();
    let file = a.file.display();
    if !o.json {
        for l in import.lines(true) {
            println!("{l}");
        }
    }
    let delete = if a.keep || !whole {
        false
    } else if a.yes {
        true
    } else if std::io::stdin().is_terminal() {
        input::tty_line(&format!(
            "Imported {} secret(s). Delete {file}? [y/N] ",
            import.len()
        ))
        .is_some_and(|a| a.eq_ignore_ascii_case("y"))
    } else {
        eprintln!("not deleting {file} (non-interactive; pass --yes to delete)");
        false
    };
    if delete {
        import.delete_file(&mut api)?;
    }
    let mut said = format!(
        "imported {} of {} secret(s) into {} at {}",
        import.saved(),
        import.len(),
        import.to(),
        api.server()
    );
    if delete {
        said.push_str("; file deleted. smith run --server gives commands access to them");
    } else if !whole {
        said.push_str(&format!(
            "; {file} is kept, because the workspace does not have every value in it"
        ));
    }
    util::answer(o.json, &said, import.report(delete));
    if a.yes && !whole {
        return Err(Fail(ExitCode::Failure, format!("{file} was not deleted")));
    }
    Ok(())
}
