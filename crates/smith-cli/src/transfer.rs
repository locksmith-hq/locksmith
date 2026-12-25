//! Sending secrets from this computer to a workspace: which project, environment and name each one gets, what the
//! workspace has already, and the writes. `smith vault move` and `smith import dotenv` differ only in where the values
//! come from. A project, environment or secret that is there stays as it is unless the user asks for a new version.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use ls_core::ExitCode;
use ls_crypto::SecretBytes;
use reqwest::Method;
use serde_json::{Value, json};

use crate::Fail;
use crate::server_cmd::{Api, encoded, text};
use crate::util::plain;
use crate::workspace::{self, Environment, MAX_VALUE, Secret, Written};

/// The longest name the API takes.
const MAX_NAME: usize = 200;

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

/// Where secrets go. The ids are known once the server has it.
pub struct Place {
    pub project: String,
    pub env: String,
    project_id: Option<String>,
    env_id: Option<String>,
}

impl Place {
    pub fn new(project: String, env: String) -> Self {
        Self {
            project,
            env,
            project_id: None,
            env_id: None,
        }
    }

    fn path(&self) -> Option<String> {
        Some(environment_path(
            self.project_id.as_deref()?,
            self.env_id.as_deref()?,
        ))
    }
}

fn environment_path(project: &str, env: &str) -> String {
    format!(
        "/v1/projects/{}/environments/{}",
        encoded(project),
        encoded(env)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// To be moved, as this version of the secret.
    Moves(u32),
    /// The workspace has it, as this version.
    Moved(u32),
    /// The workspace has it, and a user there must approve it.
    Waits,
    /// The workspace has another secret of that name.
    Taken,
    /// It can't be stored there.
    Refused(&'static str),
}

impl State {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Moves(_) => "to_move",
            Self::Moved(_) => "moved",
            Self::Waits => "waiting_for_approval",
            Self::Taken => "name_taken",
            Self::Refused(_) => "refused",
        }
    }
}

/// A secret on this computer, and what becomes of it.
pub struct Item {
    /// Where it is now, as the user knows it: `project/environment`, or a file's name.
    pub from: String,
    /// Its name here.
    pub label: String,
    /// Names the write, so that sending it twice saves it once. Never derived from the value.
    pub client_ref: String,
    pub place: usize,
    pub name: String,
    pub secret: Option<Secret>,
    pub state: State,
}

impl Item {
    pub fn new(from: String, label: &str, client_ref: String, place: usize) -> Self {
        Self {
            from,
            label: label.to_owned(),
            client_ref,
            place,
            name: variable(label),
            secret: None,
            state: State::Moves(1),
        }
    }
}

/// A project or environment name as a workspace takes it: `My_App` is `my-app` there.
pub fn slug(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| match c.to_ascii_lowercase() {
            c if c.is_ascii_alphanumeric() => c,
            _ => '-',
        })
        .collect();
    s.trim_matches('-').to_owned()
}

/// A secret's name as a workspace takes it, which is an environment variable's: `api.key` is `API_KEY` there.
fn variable(name: &str) -> String {
    name.chars()
        .map(|c| match c.to_ascii_uppercase() {
            c if c.is_ascii_alphanumeric() => c,
            _ => '_',
        })
        .collect()
}

/// Marks the items no workspace can take under their name: two with one name in one place both stay.
pub fn refuse_names(items: &mut [Item], twice: &'static str) {
    let mut uses: HashMap<(usize, String), usize> = HashMap::new();
    for i in items.iter() {
        *uses.entry((i.place, i.name.clone())).or_default() += 1;
    }
    for i in items {
        if uses[&(i.place, i.name.clone())] > 1 {
            i.state = State::Refused(twice);
        } else if i.name.len() > MAX_NAME {
            i.state = State::Refused("its name is too long for a workspace");
        }
    }
}

/// The workspace's ids of the places it has, by name (an id is a name too: `--to-project prj_…`).
pub fn locate(api: &mut Api, places: &mut [Place]) -> Result<(), Fail> {
    let is = |v: &Value, wanted: &str| text(v, "name") == wanted || text(v, "id") == wanted;
    let projects = api.list("/v1/projects", "list the projects")?;
    let mut envs: HashMap<String, Vec<Value>> = HashMap::new();
    for p in places {
        let Some(project) = projects.iter().find(|v| is(v, &p.project)) else {
            continue;
        };
        let id = text(project, "id").to_owned();
        if !envs.contains_key(&id) {
            api.keep_signed_in()?;
            let path = format!("/v1/projects/{}/environments", encoded(&id));
            envs.insert(id.clone(), api.list(&path, "list the environments")?);
        }
        let env = envs[&id].iter().find(|v| is(v, &p.env));
        p.env_id = env.map(|e| text(e, "id").to_owned());
        p.project_id = Some(id);
    }
    Ok(())
}

/// What the workspace has of `items` already.
pub fn compare(
    api: &mut Api,
    places: &[Place],
    items: &mut [Item],
    new_version: bool,
) -> Result<(), Fail> {
    for (n, place) in places.iter().enumerate() {
        let Some(path) = place.path() else { continue };
        let there = api.list(&format!("{path}/secrets"), "list the secrets")?;
        for i in items.iter_mut().filter(|i| i.place == n) {
            if matches!(i.state, State::Refused(_)) {
                continue;
            }
            let Some(s) = there.iter().find(|s| text(s, "name") == i.name) else {
                continue;
            };
            let id = text(s, "id").to_owned();
            let versions = s["version_count"].as_u64().unwrap_or(0);
            let next = u32::try_from(versions + 1).unwrap_or(u32::MAX);
            api.keep_signed_in()?;
            i.state = match workspace::written(api, &path, &id, &i.client_ref)? {
                Some(Written::Saved(v)) => State::Moved(v),
                Some(Written::Waits) => State::Waits,
                None if s["dynamic"] == true || s["cloud_role"] == true => {
                    State::Refused("the workspace has a secret of that name that holds no value")
                }
                // Made by a move that was interrupted before the value, or by hand.
                None if versions == 0 || new_version => State::Moves(next),
                None => State::Taken,
            };
            i.secret = Some(Secret {
                id,
                seal_ref: text(s, "seal_ref").to_owned(),
            });
        }
    }
    Ok(())
}

pub fn lines(places: &[Place], items: &[Item], done: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut last = None;
    for i in items {
        if last != Some((&i.from, i.place)) {
            let p = &places[i.place];
            let new = match (&p.project_id, &p.env_id) {
                (None, _) => " (new project)",
                (_, None) => " (new environment)",
                _ => "",
            };
            out.push(format!(
                "{} to {}/{}{new}",
                i.from,
                plain(&p.project),
                plain(&p.env)
            ));
            last = Some((&i.from, i.place));
        }
        let renamed = if i.name == i.label {
            String::new()
        } else {
            format!(" as {}", i.name)
        };
        let what = match i.state {
            State::Moves(1) if !done => format!("moves{renamed}"),
            State::Moves(v) if !done => format!("moves{renamed}, as the new version {v}"),
            State::Moves(_) => "not moved yet".to_owned(),
            State::Moved(v) => format!("is in the workspace{renamed} (version {v})"),
            State::Waits => {
                format!("is in the workspace{renamed} and waits for another user's approval there")
            }
            State::Taken => format!(
                "stays: the workspace already has {} (--new-version adds this value to it)",
                i.name
            ),
            State::Refused(why) => format!("stays: {why}"),
        };
        out.push(format!("  {}  {what}", i.label));
    }
    out
}

/// Makes the projects and environments that `items` need and the workspace lacks.
pub fn make_places(api: &mut Api, places: &mut [Place], items: &[Item]) -> Result<(), Fail> {
    for n in 0..places.len() {
        let needed = items
            .iter()
            .any(|i| i.place == n && matches!(i.state, State::Moves(_)));
        if !needed || places[n].env_id.is_some() {
            continue;
        }
        api.keep_signed_in()?;
        if places[n].project_id.is_none() {
            let new = json!({ "name": places[n].project });
            let (status, body) = api.ask(Method::POST, "/v1/projects", Some(&new))?;
            api.read(status, &body, "create a project")?;
            // A new project comes with the workspace's usual environments.
            locate(api, places)?;
        }
        let Some(project) = places[n].project_id.clone() else {
            return Err(fail(
                "the server made a project but does not list it: run the command again",
            ));
        };
        if places[n].env_id.is_none() {
            let name = &places[n].env;
            let production = matches!(name.as_str(), "production" | "prod");
            let new = json!({ "name": name, "production": production });
            let path = format!("/v1/projects/{}/environments", encoded(&project));
            let (status, body) = api.ask(Method::POST, &path, Some(&new))?;
            let made = api.read(status, &body, "create an environment")?;
            places[n].env_id = Some(text(&made, "id").to_owned());
        }
    }
    Ok(())
}

/// Moves what is to be moved. An error stops it; what was moved before is kept, and the next run goes on from there.
///
/// `value` gives an item's value by its position, `saved` hears of each one the server took.
pub fn send(
    api: &mut Api,
    places: &[Place],
    items: &mut [Item],
    mut value: impl FnMut(usize) -> Result<SecretBytes, Fail>,
    mut saved: impl FnMut(usize) -> Result<(), Fail>,
) -> Result<(), Fail> {
    let signers = workspace::signers(api)?;
    let mut open: HashMap<usize, Environment> = HashMap::new();
    for (n, i) in items.iter_mut().enumerate() {
        let State::Moves(version) = i.state else {
            continue;
        };
        api.keep_signed_in()?;
        let value = value(n)?;
        if value.expose().len() > MAX_VALUE {
            i.state = State::Refused("its value is too large for a workspace (74 KB at most)");
            continue;
        }
        let path = places[i.place]
            .path()
            .ok_or_else(|| fail("the server did not say where the environment is"))?;
        let env = match open.entry(i.place) {
            Entry::Occupied(e) => e.into_mut(),
            Entry::Vacant(e) => e.insert(Environment::open(api, path)?),
        };
        if i.secret.is_none() {
            i.secret = env.create(api, &i.name)?;
        }
        let Some(secret) = &i.secret else {
            i.state = State::Taken;
            continue;
        };
        let done = env.write(api, &signers, secret, version, &value, &i.client_ref)?;
        i.state = match done {
            Written::Saved(v) => State::Moved(v),
            Written::Waits => State::Waits,
        };
        saved(n)?;
    }
    Ok(())
}

/// Asks the server for each secret that is said to be there.
pub fn verify(api: &mut Api, places: &[Place], items: &mut [Item]) -> Result<(), Fail> {
    for i in items {
        let State::Moved(version) = i.state else {
            continue;
        };
        api.keep_signed_in()?;
        let (Some(path), Some(secret)) = (places[i.place].path(), &i.secret) else {
            continue;
        };
        if workspace::written(api, &path, &secret.id, &i.client_ref)?
            != Some(Written::Saved(version))
        {
            return Err(fail(format!(
                "the server does not confirm {} in {}/{}. Nothing on this computer was changed: run the command again",
                i.name, places[i.place].project, places[i.place].env
            )));
        }
    }
    Ok(())
}
