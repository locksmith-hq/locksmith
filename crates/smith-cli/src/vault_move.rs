//! `smith vault move`: the local vault's secrets go to a workspace, because Locksmith stops keeping secrets on a
//! computer. Each value is opened in memory, encrypted for its new environment and sent; the server never sees it.
//!
//! Every write carries the id of the version it came from ([`client_ref`]), so a move that was interrupted can be run
//! again and saves nothing twice. The vault is deleted only on a separate yes, and never while the server does not
//! confirm each of its secrets.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::Args;
use ls_core::ExitCode;
use ls_ipc::Request;
use ls_vault::{SecretMeta, Vault};
use serde_json::{Value, json};

use crate::input::{self, Opts};
use crate::server_cmd::{self, Api};
use crate::transfer::{
    Item, Place, State, compare, lines, locate, make_places, refuse_names, send, slug, verify,
};
use crate::util;
use crate::vault_cmds::{dir, fail as vault_fail, precheck, unlock};
use crate::{Fail, audit_cmds, session};

#[derive(Args)]
pub struct MoveArgs {
    /// The workspace's id (`org_…`), when you are in more than one.
    #[arg(long, value_name = "ID")]
    org: Option<String>,
    /// Only this project of the vault.
    #[arg(short, long)]
    project: Option<String>,
    /// Only this environment of the project.
    #[arg(short, long, requires = "project")]
    env: Option<String>,
    /// The workspace's project to move to, by name (default: the same name).
    #[arg(long, value_name = "NAME", requires = "project")]
    to_project: Option<String>,
    /// The project's environment to move to, by name (default: the same name).
    #[arg(long, value_name = "NAME", requires = "env")]
    to_env: Option<String>,
    /// Where the workspace already has a secret of that name, add the vault's value as its new version.
    #[arg(long)]
    new_version: bool,
    /// Show what would move, and change nothing.
    #[arg(long)]
    dry_run: bool,
    /// Move without asking.
    #[arg(long)]
    yes: bool,
    /// Delete the vault without asking, once the workspace has every secret in it.
    #[arg(long, conflicts_with_all = ["project", "dry_run"])]
    delete_vault: bool,
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

/// Names this write after the vault's own version, whose id is random. Never after the value.
fn client_ref(m: &SecretMeta) -> String {
    format!("vault:{}", hex(&m.version_id))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Which place and name each secret gets. Two of the vault's secrets that would share a name there both stay.
fn arrange(a: &MoveArgs, found: &[SecretMeta]) -> Result<(Vec<Place>, Vec<Item>), Fail> {
    let mut places: Vec<Place> = Vec::new();
    let mut items = Vec::new();
    for from in found {
        let project = a.to_project.clone().unwrap_or_else(|| slug(&from.project));
        let env = a.to_env.clone().unwrap_or_else(|| slug(&from.environment));
        if project.is_empty() || env.is_empty() {
            return Err(Fail(
                ExitCode::Usage,
                format!(
                    "{}/{} has no letter or digit in one of its names, so a workspace can't use it: move it on its own with --project, --env, --to-project and --to-env",
                    from.project, from.environment
                ),
            ));
        }
        let at = places
            .iter()
            .position(|p| p.project == project && p.env == env);
        let place = at.unwrap_or_else(|| {
            places.push(Place::new(project, env));
            places.len() - 1
        });
        let here = format!("{}/{}", from.project, from.environment);
        items.push(Item::new(here, &from.name, client_ref(from), place));
    }
    refuse_names(
        &mut items,
        "another secret of the vault gets the same name there",
    );
    Ok((places, items))
}

/// The vault's audit log as a file of its own: it is a record, and holds names and never values. Every field goes with
/// it, the hash chain's and the MACs too, so that the recovery phrase can still show whether a line was changed.
fn keep_audit_log(vault: &Vault) -> Result<PathBuf, Fail> {
    let events = vault.audit_list(u32::MAX).map_err(vault_fail)?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let path = ls_core::config_dir().join(format!("vault-audit-log-{now}.jsonl"));
    let bad = |e: std::io::Error| fail(format!("cannot write {}: {e}", path.display()));
    let mut f = ls_platform::fs::PrivateFile::new()
        .create_new(true)
        .open(&path)
        .map_err(bad)?;
    for e in events {
        let r = e.record;
        let line = json!({
            "seq": e.seq, "ts": r.ts, "session_id": r.session_id, "actor_pid": r.actor_pid,
            "actor_start": r.actor_start, "actor_exe": r.actor_exe, "actor_exe_hash": r.actor_exe_hash,
            "action": r.action, "target": r.target, "policy_rule": r.policy_rule, "decision": r.decision,
            "prev_hash": hex(&e.prev_hash), "mac": hex(&e.mac),
        });
        writeln!(f, "{line}").map_err(bad)?;
    }
    f.sync_all().map_err(bad)?;
    Ok(path)
}

/// Deletes the vault. Only when the workspace has the current version of every secret that is in it now.
fn delete(vault: Vault, d: &Path, items: &[Item]) -> Result<PathBuf, Fail> {
    // The current versions the workspace has.
    let there: HashSet<&str> = items
        .iter()
        .filter(|i| matches!(i.state, State::Moved(_)))
        .map(|i| i.client_ref.as_str())
        .collect();
    let now = vault.list_secrets(None, None).map_err(vault_fail)?;
    if !now.iter().all(|m| there.contains(client_ref(m).as_str())) {
        return Err(fail(
            "the vault changed during the move, so it was not deleted: run the command again",
        ));
    }
    // A running daemon holds the vault open, and its key.
    if let Ok(mut daemon) = session::connect(false) {
        session::call(&mut daemon, &Request::Lock)?;
    }
    precheck(d)?;
    audit_cmds::record(&vault, "DELETE_VAULT", d.display().to_string(), "cli")?;
    let log = keep_audit_log(&vault)?;
    drop(vault);
    std::fs::remove_dir_all(d).map_err(|e| {
        fail(format!(
            "the workspace has every secret, but {} could not be deleted: {e}",
            d.display()
        ))
    })?;
    Ok(log)
}

fn yes(question: &str) -> bool {
    input::tty_line(question).is_some_and(|a| a.eq_ignore_ascii_case("y"))
}

fn count(items: &[Item], is: fn(State) -> bool) -> usize {
    items.iter().filter(|i| is(i.state)).count()
}

pub fn run(o: &Opts, a: MoveArgs) -> Result<(), Fail> {
    let d = dir();
    precheck(&d)?;
    if o.json && !a.yes && !a.dry_run {
        return Err(Fail(
            ExitCode::Usage,
            "with --json, give --yes to move or --dry-run to see the plan".into(),
        ));
    }
    // Before the passphrase: without a sign-in there is nowhere to move to.
    let mut api = server_cmd::as_user(a.org.as_deref(), "")?;
    let vault = unlock(o)?;
    let found = vault
        .list_secrets(a.project.as_deref(), a.env.as_deref())
        .map_err(vault_fail)?;
    if found.is_empty() && a.project.is_some() {
        return Err(Fail(
            ExitCode::NotFound,
            "the vault has no secrets there".into(),
        ));
    }
    let older = found.iter().filter(|m| m.version > 1).count();
    let (mut places, mut items) = arrange(&a, &found)?;
    api.keep_signed_in()?;
    locate(&mut api, &mut places)?;
    compare(&mut api, &places, &mut items, a.new_version)?;

    let to_move = |items: &[Item]| count(items, |s| matches!(s, State::Moves(_)));
    if !o.json {
        eprintln!(
            "Moving from the vault on this computer to {}:",
            api.server()
        );
        for l in lines(&places, &items, false) {
            eprintln!("{l}");
        }
        if older > 0 {
            let theirs = if a.delete_vault {
                "are deleted with the vault"
            } else {
                "stay in the vault"
            };
            eprintln!(
                "Only current versions move. {older} secret(s) also have older versions, which {theirs}."
            );
        }
    }
    let n = to_move(&items);
    if a.dry_run {
        report(o, &api, &found, older, &places, &items, None);
        return Ok(());
    }
    if n > 0 {
        if !a.yes && !yes(&format!("Move {n} secret(s)? [y/N] ")) {
            return Err(Fail(
                ExitCode::Blocked,
                "not confirmed; nothing moved (use --yes in scripts)".into(),
            ));
        }
        let is_moved = |s| matches!(s, State::Moved(_));
        let is_waiting = |s| s == State::Waits;
        let before = (count(&items, is_moved), count(&items, is_waiting));
        let sent = make_places(&mut api, &mut places, &items).and_then(|()| {
            let value = |n: usize| {
                let m = &found[n];
                (vault.get_secret(&m.project, &m.environment, &m.name)).map_err(vault_fail)
            };
            let saved = |n: usize| {
                let m = &found[n];
                let target = format!("{}/{}/{}", m.project, m.environment, m.name);
                audit_cmds::record(&vault, "MOVE", target, "cli")
            };
            send(&mut api, &places, &mut items, value, saved)
        });
        if let Err(Fail(code, why)) = sent {
            let moved = count(&items, is_moved) - before.0;
            let waits = match count(&items, is_waiting) - before.1 {
                0 => String::new(),
                n => format!(", {n} wait(s) for another user's approval"),
            };
            return Err(Fail(
                code,
                format!(
                    "{why}. {moved} of {n} secret(s) moved{waits}; the vault is unchanged, and running the command again goes on from here"
                ),
            ));
        }
        verify(&mut api, &places, &mut items)?;
    }

    let all = items.iter().all(|i| matches!(i.state, State::Moved(_)));
    let whole = a.project.is_none();
    let asked = a.delete_vault
        || (whole
            && all
            && !o.json
            && !a.yes
            && yes(&if items.is_empty() {
                "The vault is empty. Delete it from this computer? [y/N] ".to_owned()
            } else {
                format!(
                    "The workspace has all {} secret(s) of the vault. Delete the vault on this computer? Older versions go with it. [y/N] ",
                    items.len()
                )
            }));
    let log = if asked && all {
        Some(delete(vault, &d, &items)?)
    } else {
        None
    };
    report(o, &api, &found, older, &places, &items, log.as_deref());
    if a.delete_vault && log.is_none() {
        return Err(fail(
            "the vault was not deleted: the workspace does not have every secret in it",
        ));
    }
    Ok(())
}

fn report(
    o: &Opts,
    api: &Api,
    found: &[SecretMeta],
    older: usize,
    places: &[Place],
    items: &[Item],
    log: Option<&Path>,
) {
    let rows: Vec<Value> = items
        .iter()
        .zip(found)
        .map(|(i, m)| {
            let p = &places[i.place];
            json!({
                "project": m.project, "environment": m.environment, "name": m.name,
                "to_project": p.project, "to_environment": p.env, "to_name": i.name,
                "state": i.state.slug(),
                "version": match i.state { State::Moved(v) => Some(v), _ => None },
                "reason": match i.state { State::Refused(why) => Some(why), _ => None },
            })
        })
        .collect();
    let done = !items.iter().any(|i| matches!(i.state, State::Moves(_)));
    let mut said = Vec::new();
    if done {
        let there = count(items, |s| matches!(s, State::Moved(_)));
        said.push(if items.is_empty() {
            "The vault has no secrets to move.".to_owned()
        } else {
            format!(
            "{there} of {} secret(s) are in the workspace. smith compared names and version numbers; the server never gives values back to compare.",
            items.len()
        )});
        let waits = count(items, |s| s == State::Waits);
        if waits > 0 {
            said.push(format!(
                "{waits} wait(s) for another user's approval in the console."
            ));
        }
        if there + waits < items.len() {
            said.extend(
                lines(places, items, true)
                    .into_iter()
                    .filter(|l| l.contains("  stays: ")),
            );
        }
        said.push(match log {
            Some(p) => format!(
                "The vault is deleted. Its audit log is in {}. A deleted file can sometimes be recovered from a disk, so replace the keys that matter most.",
                p.display()
            ),
            None => "The vault on this computer is unchanged.".to_owned(),
        });
    } else {
        said.push("Nothing was changed.".to_owned());
    }
    util::answer(
        o.json,
        &said.join("\n"),
        json!({
            "server": api.server(), "workspace": api.org, "secrets": rows,
            "vault_deleted": log.is_some(), "audit_log": log,
            "with_older_versions": older,
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args() -> MoveArgs {
        MoveArgs {
            org: None,
            project: None,
            env: None,
            to_project: None,
            to_env: None,
            new_version: false,
            dry_run: false,
            yes: false,
            delete_vault: false,
        }
    }

    fn secret(project: &str, environment: &str, name: &str, id: u8) -> SecretMeta {
        SecretMeta {
            project: project.into(),
            environment: environment.into(),
            name: name.into(),
            version: 1,
            created_at: 0,
            updated_at: 0,
            version_id: [id; 16],
        }
    }

    #[test]
    fn names_become_what_a_workspace_takes_and_clashes_stay() {
        let found = [
            secret("My_App", "development", "api.key", 1),
            secret("my-app", "development", "API_KEY", 2),
            secret("my-app", "development", "OTHER", 3),
            secret("my-app", "prod", "API_KEY", 4),
        ];
        let Ok((places, items)) = arrange(&args(), &found) else {
            panic!()
        };
        let at: Vec<_> = places
            .iter()
            .map(|p| (p.project.as_str(), p.env.as_str()))
            .collect();
        assert_eq!(at, [("my-app", "development"), ("my-app", "prod")]);
        let clash = State::Refused("another secret of the vault gets the same name there");
        let states: Vec<_> = items.iter().map(|i| i.state).collect();
        assert_eq!(states, [clash, clash, State::Moves(1), State::Moves(1)]);
        assert!(arrange(&args(), &[secret("__", "development", "A", 1)]).is_err());
    }

    #[test]
    fn a_write_is_named_after_the_version_and_the_api_takes_the_name() {
        let r = client_ref(&secret("p", "e", "N", 0xab));
        assert_eq!(r, format!("vault:{}", "ab".repeat(16)));
        assert!(r.len() <= 64);
    }
}
