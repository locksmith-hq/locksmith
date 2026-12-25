//! `smith export --workspace`: every value of the workspace in one file, for whoever leaves Locksmith or keeps a copy.
//!
//! The values come sealed to a key made here for this one export, so the server's API never sees them. The server gives
//! nothing until the same user approves the export in the console with a two-factor code. The file is the one place where
//! values land on a computer on purpose, so the command says what to do with it.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ls_connector::workspace_export::{ExportKey, Exported, LeftOut};
use ls_core::ExitCode;
use reqwest::Method;
use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Fail;
use crate::input::agent_detected;
use crate::server_cmd::{self, Api, text};
use crate::session;
use crate::util::plain;
use crate::vault_cmds::{Format, env_line, new_file};

const ROUTE: &str = "/v1/workspace-exports";
const WHAT: &str = "export the workspace";
const ASK_EVERY: Duration = Duration::from_secs(2);
/// The server stops waiting for an approval after 10 minutes.
const WAIT: Duration = Duration::from_secs(11 * 60);
/// Tries of one page, when the server could not prepare it.
const TRIES: u32 = 3;

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

pub fn run(json: bool, org: Option<&str>, format: Format, out: &Path) -> Result<(), Fail> {
    let agent =
        agent_detected().or_else(|| session::in_session().then(|| "an agent session".into()));
    if let Some(agent) = agent {
        return Err(Fail(
            ExitCode::Blocked,
            format!(
                "agent environment detected ({agent}): a workspace is exported by a user, not by an agent"
            ),
        ));
    }
    let mut api = server_cmd::as_user(org, "")?;
    // Made before anyone is asked to approve: an export that cannot be kept is worth nothing.
    let mut file = Unfinished {
        file: new_file(out)?,
        path: out,
        done: false,
    };
    let key = ExportKey::new()?;
    let id = approved(&mut api, &key)?;
    let (items, left_out) = read(&mut api, &key, &id)?;
    let (body, not_text) = match format {
        Format::Json => as_json(&items)?,
        Format::Env => as_env(&items),
    };
    file.file
        .write_all(body.as_bytes())
        .and_then(|()| file.file.sync_all())
        .map_err(|e| fail(format!("cannot write {}: {e}", out.display())))?;
    file.done = true;
    drop(file);
    say(json, format, out, items.len(), &left_out, not_text);
    Ok(())
}

/// The file until it is whole: removed again when anything fails.
struct Unfinished<'a> {
    file: std::fs::File,
    path: &'a Path,
    done: bool,
}

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.file.set_len(0);
            let _ = std::fs::remove_file(self.path);
        }
    }
}

/// Asks for the export and waits until the user approved it in the console; its id.
fn approved(api: &mut Api, key: &ExportKey) -> Result<String, Fail> {
    let ask = json!({ "public_key": key.public() });
    let (status, body) = api.ask(Method::POST, ROUTE, Some(&ask))?;
    let made = api.read(status, &body, WHAT)?;
    let id = text(&made, "id").to_owned();
    let org = api.json(Method::GET, "/v1/orgs/current", "read your workspace")?;
    let mut e = std::io::stderr();
    let _ = writeln!(
        e,
        "This exports the value of all {} secrets of the workspace {}.\nTo approve it, open\n  {}/#/export/{}/{}\n\
         and check that it shows this code:\n  {}\nWaiting for approval...",
        made["item_count"].as_u64().unwrap_or_default(),
        plain(text(&org, "name")),
        api.server(),
        plain(text(&org, "id")),
        plain(&id),
        plain(text(&made, "code")),
    );
    let since = Instant::now();
    while since.elapsed() < WAIT {
        std::thread::sleep(ASK_EVERY);
        api.keep_signed_in()?;
        // A server that does not answer for a moment has not refused.
        let Ok((status, body)) = api.ask(Method::GET, &format!("{ROUTE}/{id}"), None) else {
            continue;
        };
        if status >= 500 {
            continue;
        }
        let now = api.read(status, &body, WHAT)?;
        match text(&now, "state") {
            "waiting" => {}
            "approved" => return Ok(id),
            "denied" => return Err(Fail(ExitCode::Blocked, "the export was denied".into())),
            _ => break,
        }
    }
    Err(fail(
        "the export was not approved in time: run the command again",
    ))
}

/// Every value, a page at a time.
fn read(api: &mut Api, key: &ExportKey, id: &str) -> Result<(Vec<Exported>, Vec<LeftOut>), Fail> {
    let (mut items, mut left_out) = (Vec::new(), Vec::new());
    let mut after = None::<String>;
    loop {
        let mut tries = 0;
        let body = loop {
            api.keep_signed_in()?;
            tries += 1;
            let ask = after.as_ref().map_or(json!({}), |a| json!({ "after": a }));
            let answer = api.ask(Method::POST, &format!("{ROUTE}/{id}/read"), Some(&ask));
            match answer {
                Ok((200, body)) => break body,
                Ok((500.., _)) | Err(_) if tries < TRIES => std::thread::sleep(ASK_EVERY),
                Ok((status, body)) => {
                    api.read(status, &body, WHAT)?;
                    return Err(fail("the server's answer to the export could not be read"));
                }
                Err(e) => return Err(e),
            }
        };
        let page = key.open(&body)?;
        items.extend(page.items);
        left_out.extend(page.left_out);
        match page.next {
            Some(next) if after.as_ref() != Some(&next) => after = Some(next),
            Some(_) => return Err(fail("the server's answer to the export repeats itself")),
            None => return Ok((items, left_out)),
        }
    }
}

/// A value as JSON: text as it is, anything else in base64, so that nothing is lost. Wiped after use.
#[derive(Serialize)]
#[serde(untagged)]
enum Shown<'a> {
    Text(&'a str),
    Bytes {
        #[serde(serialize_with = "as_text")]
        base64: Zeroizing<String>,
    },
}

fn as_text<S: serde::Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v)
}

fn shown(value: &[u8]) -> Shown<'_> {
    std::str::from_utf8(value).map_or_else(
        |_| Shown::Bytes {
            base64: Zeroizing::new(B64.encode(value)),
        },
        Shown::Text,
    )
}

/// Project, environment, name, value. With how many values are not text.
fn as_json(items: &[Exported]) -> Result<(Zeroizing<String>, usize), Fail> {
    let mut all: BTreeMap<&str, BTreeMap<&str, BTreeMap<&str, Shown<'_>>>> = BTreeMap::new();
    let mut not_text = 0;
    for i in items {
        let value = shown(&i.secret.value);
        not_text += usize::from(matches!(value, Shown::Bytes { .. }));
        all.entry(&i.project)
            .or_default()
            .entry(&i.environment)
            .or_default()
            .insert(&i.secret.name, value);
    }
    let mut body = Zeroizing::new(
        serde_json::to_string_pretty(&all).map_err(|_| fail("cannot write the values as JSON"))?,
    );
    body.push('\n');
    Ok((body, not_text))
}

/// A part for each environment. A value that is not text becomes `NAME_BASE64`.
fn as_env(items: &[Exported]) -> (Zeroizing<String>, usize) {
    let mut sorted: Vec<&Exported> = items.iter().collect();
    sorted.sort_by_key(|i| (&i.project, &i.environment, &i.secret.name));
    let mut body = Zeroizing::new(String::new());
    let (mut last, mut not_text) = (None, 0);
    for i in sorted {
        let place = (&i.project, &i.environment);
        if last != Some(place) {
            body.push_str(&format!(
                "# {} / {}\n",
                plain(&i.project),
                plain(&i.environment)
            ));
            last = Some(place);
        }
        match shown(&i.secret.value) {
            Shown::Text(v) => env_line(&mut body, &i.secret.name, v),
            Shown::Bytes { base64 } => {
                not_text += 1;
                env_line(&mut body, &format!("{}_BASE64", i.secret.name), &base64);
            }
        }
    }
    (body, not_text)
}

fn say(
    json: bool,
    format: Format,
    out: &Path,
    count: usize,
    left_out: &[LeftOut],
    not_text: usize,
) {
    if json {
        let left: Vec<Value> = left_out
            .iter()
            .map(|l| {
                json!({
                    "project": l.project, "environment": l.environment, "name": l.name, "reason": l.reason,
                })
            })
            .collect();
        println!(
            "{}",
            json!({ "exported": count, "file": out, "left_out": left, "base64": not_text })
        );
    }
    let mut e = std::io::stderr();
    let _ = writeln!(e, "Wrote {count} secret(s) to {}.", out.display());
    if not_text > 0 {
        let how = match format {
            Format::Json => "as {\"base64\": ...}",
            Format::Env => "as NAME_BASE64",
        };
        let _ = writeln!(e, "{not_text} of them are not text and are written {how}.");
    }
    if !left_out.is_empty() {
        let _ = writeln!(e, "Not in it, because Locksmith holds no value for them:");
        for l in left_out {
            let why = match l.reason.as_str() {
                "no_value" => "no value was saved yet",
                "cloud_role" => "a cloud role",
                "dynamic" => "a dynamic secret, made for each use",
                _ => "no stored value",
            };
            let _ = writeln!(
                e,
                "  {}/{}/{}: {why}",
                plain(&l.project),
                plain(&l.environment),
                plain(&l.name)
            );
        }
    }
    let _ = writeln!(
        e,
        "The values are readable in that file, also by an agent that runs on this computer. Delete it as soon as you \
         have used it."
    );
}
