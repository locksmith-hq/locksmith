//! `smith whoami` and `smith logout`: the user sign-in (OS keystore, [`crate::user_login`]) and
//! the agent sign-in (`agent.json`, `ls-connector`) of this machine.

use crate::user_login::{self, TokenSet};
use crate::{Fail, util};
use clap::Args;
use ls_connector::State;
use ls_core::ExitCode;
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use std::io::Read;
use std::time::Duration;

#[derive(Args)]
pub struct LogoutArgs {
    /// Only the user sign-in (`smith login --user`).
    #[arg(long, conflicts_with = "agent")]
    user: bool,
    /// Only the agent or workload sign-in (`smith login --agent`, `--workload`).
    #[arg(long)]
    agent: bool,
}

pub fn logout(json: bool, a: &LogoutArgs) -> Result<ExitCode, Fail> {
    let mut said = Vec::new();
    let mut agent = false;
    if !a.user {
        let expires = State::load().ok().map(|s| s.expires_at());
        agent = match std::fs::remove_file(State::path()) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => {
                return Err(Fail(
                    ExitCode::Failure,
                    format!("cannot remove {}: {e}", State::path().display()),
                ));
            }
        };
        if agent {
            // Nothing here can end the token at the gateway: say when it ends by itself.
            said.push(match expires.and_then(|t| i64::try_from(t).ok()) {
                Some(t) => format!(
                    "signed out the agent (its token, if copied elsewhere, works until {})",
                    util::when(t)
                ),
                None => "signed out the agent".into(),
            });
        }
    }
    let mut user = false;
    if !a.agent {
        user = match user_login::sign_out() {
            Ok(was) => was,
            // A CI machine has no keystore, so there is no user to sign out either.
            Err(Fail(_, why)) if !a.user => {
                eprintln!("smith: note: no user sign-in was looked for: {why}");
                false
            }
            Err(e) => return Err(e),
        };
        if user {
            said.push("signed out the user".into());
        }
    }
    if said.is_empty() {
        said.push("nobody was signed in".into());
    }
    util::answer(
        json,
        &said.join("\n"),
        json!({ "user": user, "agent": agent }),
    );
    Ok(ExitCode::Ok)
}

/// The user's email and id, from the server the sign-in is for (never another one).
fn profile(t: &TokenSet) -> Option<Value> {
    let server = t.about.server.as_deref()?;
    let resp = ls_http::blocking_builder()
        .ok()?
        .timeout(Duration::from_secs(20))
        .build()
        .ok()?
        .get(format!("{server}/v1/me"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", t.access.expose_secret()),
        )
        .send()
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut body = Vec::new();
    // Bounded; a profile carries a small picture.
    resp.take(4 << 20).read_to_end(&mut body).ok()?;
    serde_json::from_slice(&body).ok()
}

/// Exit code 5 (not found) when no sign-in here works.
pub fn whoami(json: bool) -> Result<ExitCode, Fail> {
    let mut lines = Vec::new();
    let mut signed_in = false;
    let user = match user_login::session() {
        Ok(None) => Value::Null,
        Ok(Some(t)) => {
            signed_in = true;
            let me = profile(&t);
            let email = me.as_ref().and_then(|m| m["email"].as_str());
            let at = t.about.server.as_deref().unwrap_or(&t.about.issuer);
            lines.push(match email {
                Some(e) => format!("user:  {e} at {at}"),
                None => format!("user:  signed in at {at} (the server did not say as whom)"),
            });
            json!({ "server": t.about.server, "issuer": t.about.issuer, "email": email,
                    "user_id": me.as_ref().map(|m| m["user_id"].clone()) })
        }
        // An ended sign-in or no keystore must not hide the agent's.
        Err(Fail(_, why)) => {
            lines.push(format!("user:  {why}"));
            json!({ "error": why })
        }
    };
    let agent = if State::path().exists() {
        match State::load() {
            Ok(s) => {
                let fresh = s.ensure_fresh().is_ok();
                signed_in |= fresh;
                let until = util::when(i64::try_from(s.expires_at()).unwrap_or(i64::MAX));
                lines.push(format!(
                    "agent: {} at {} ({} {until})",
                    if fresh { "signed in" } else { "expired" },
                    s.gateway_url(),
                    if fresh { "until" } else { "since" },
                ));
                json!({ "gateway": s.gateway_url(), "expires_at_unix": s.expires_at(), "expired": !fresh })
            }
            Err(e) => {
                lines.push(format!("agent: {}", e.message));
                json!({ "error": e.message })
            }
        }
    } else {
        Value::Null
    };
    if lines.is_empty() {
        lines.push("not signed in (`smith login --user` or `smith login --agent`)".into());
    }
    util::answer(
        json,
        &lines.join("\n"),
        json!({ "user": user, "agent": agent }),
    );
    Ok(if signed_in {
        ExitCode::Ok
    } else {
        ExitCode::NotFound
    })
}
