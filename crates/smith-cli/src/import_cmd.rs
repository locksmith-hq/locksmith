//! `smith import dotenv` and the `.env` step of `smith init`: a file's values go to a workspace, each encrypted here
//! for its environment. The file is deleted only when the workspace has every one of them.

use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};

use clap::Args;
use ls_core::ExitCode;
use ls_crypto::SecretBytes;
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

/// A file's entries on their way to one environment.
pub struct Import {
    file: PathBuf,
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

pub fn read(file: &Path) -> Result<Vec<(String, SecretBytes)>, Fail> {
    let src = Zeroizing::new(std::fs::read_to_string(file).map_err(|e| {
        Fail(
            ExitCode::Failure,
            format!("cannot read {}: {e}", file.display()),
        )
    })?);
    dotenv::parse(&src).map_err(|m| Fail(ExitCode::Usage, format!("{}: {m}", file.display())))
}

impl Import {
    /// Names every write at random: the file has no versions, and a name made from a value would say something of it.
    pub fn new(
        file: PathBuf,
        entries: Vec<(String, SecretBytes)>,
        project: &str,
        env: &str,
    ) -> Self {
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
        locate(api, &mut self.places)?;
        compare(api, &self.places, &mut self.items, new_version)
    }

    pub fn lines(&self, done: bool) -> Vec<String> {
        lines(&self.places, &self.items, done)
    }

    pub fn send(&mut self, api: &mut Api) -> Result<(), Fail> {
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

    /// Deletes the file, once the server has confirmed each of its values.
    pub fn delete_file(&mut self, api: &mut Api) -> Result<(), Fail> {
        verify(api, &self.places, &mut self.items)?;
        std::fs::remove_file(&self.file).map_err(|e| {
            Fail(
                ExitCode::Failure,
                format!("imported, but cannot delete {}: {e}", self.file.display()),
            )
        })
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
    let entries = read(&a.file)?;
    if entries.is_empty() {
        return Err(Fail(
            ExitCode::Usage,
            format!("{} contains no entries", a.file.display()),
        ));
    }
    let (project, env) = target(&a)?;
    let mut api = server_cmd::as_user(a.org.as_deref(), "")?;
    let mut import = Import::new(a.file.clone(), entries, &project, &env);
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
