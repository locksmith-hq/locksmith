//! The request role's own password (self-host-docker.md S6). Migration 0001 creates `locksmith_app` with a fixed
//! development password. A self-hosted install that gives only `DATABASE_OWNER_URL` (the database's bootstrap user)
//! gets, at every start, the migrations applied and `locksmith_app` set to the install's password from the data
//! directory, and serves requests with a `DATABASE_URL` built from both. Setting `DATABASE_URL` turns this off.

use std::time::Duration;

use ls_control_plane::config::{ENV_DATABASE_OWNER_URL, ENV_DATABASE_URL};
use ls_control_plane::migrate::{AppPasswordError, run_and_set_app_password};
use secrecy::SecretString;

use crate::self_hosted::Lookup;

/// The password's variable: made in the data directory ([`crate::keys`]), or set by hand.
pub const ENV_APP_DB_PASSWORD: &str = "LOCKSMITH_APP_DB_PASSWORD";

/// The database could not be prepared; the reason is already on stderr.
#[derive(Debug)]
pub struct CannotStart;

/// `owner` with its user and password replaced by `locksmith_app` and `password`.
fn app_url(owner: &str, password: &str) -> Option<String> {
    let (scheme, rest) = owner.split_once("://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!host.is_empty()).then(|| format!("{scheme}://locksmith_app:{password}@{host}{tail}"))
}

/// When `DATABASE_URL` is unset and both the owner URL and the app password are known: wait for the database,
/// migrate, set the password, and answer `DATABASE_URL` from then on. Otherwise `lookup` as it is. Reports on stderr
/// (telemetry is not up yet), never a URL or a password.
pub async fn prepare(lookup: Lookup) -> Result<Lookup, CannotStart> {
    if lookup(ENV_DATABASE_URL).is_some_and(|v| !v.trim().is_empty()) {
        return Ok(lookup);
    }
    let (Some(owner), Some(password)) =
        (lookup(ENV_DATABASE_OWNER_URL), lookup(ENV_APP_DB_PASSWORD))
    else {
        return Ok(lookup);
    };
    let Some(url) = app_url(&owner, &password) else {
        eprintln!("environment variable {ENV_DATABASE_OWNER_URL} has an invalid value");
        return Err(CannotStart);
    };
    let Ok(options) = ls_control_plane::db::connect_options(&SecretString::from(owner)) else {
        eprintln!("environment variable {ENV_DATABASE_OWNER_URL} has an invalid value");
        return Err(CannotStart);
    };
    let password = SecretString::from(password);
    let mut delay = Duration::from_secs(1);
    loop {
        match run_and_set_app_password(options.clone(), &password).await {
            Ok(()) => break,
            Err(
                e @ (AppPasswordError::BadPassword
                | AppPasswordError::Alter(_)
                | AppPasswordError::NewerSchema(_)),
            ) => {
                eprintln!("cannot start: {e}");
                return Err(CannotStart);
            }
            Err(e) => {
                eprintln!(
                    "waiting for the database ({e}); retrying in {}s",
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        }
    }
    Ok(std::sync::Arc::new(move |k: &str| {
        if k == ENV_DATABASE_URL {
            Some(url.clone())
        } else {
            lookup(k)
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::app_url;

    #[test]
    fn the_app_url_keeps_host_database_and_options() {
        assert_eq!(
            app_url(
                "postgres://locksmith:pw@postgres:5432/locksmith?sslmode=disable",
                "abc_-1"
            )
            .as_deref(),
            Some("postgres://locksmith_app:abc_-1@postgres:5432/locksmith?sslmode=disable")
        );
        assert_eq!(
            app_url("postgresql://db/locksmith", "p").as_deref(),
            Some("postgresql://locksmith_app:p@db/locksmith")
        );
        assert_eq!(app_url("not a url", "p"), None);
    }
}
