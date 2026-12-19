//! The database roles at start (self-host-docker.md S6, gap C-7). Migrations 0001 and 0008 create `locksmith_owner`,
//! `locksmith_app` and `audit_verifier` with development passwords that are public; no install may keep one
//! ([`ls_control_plane::db_roles`]).
//!
//! - Only `DATABASE_OWNER_URL` (the database's own user; the compose bundle and the Helm chart): at every start the
//!   roles are made without a login when missing, the migrations applied, `locksmith_app` given the install's
//!   password from the data directory, and the owner's and verifier's public logins taken away. Requests use a
//!   `DATABASE_URL` built from both.
//! - `DATABASE_URL` set by the operator, with `DATABASE_OWNER_URL`: the same, except `locksmith_app` keeps the
//!   operator's password.
//! - `DATABASE_URL` alone, or with `LOCKSMITH_MIGRATE_ON_START=0`: nothing is changed; the roles are only checked
//!   (`locksmith migrate` closes the public logins the same way).
//!
//! Whichever way, when a role still logs in with its public password the server does not start, and says what to run.

use std::time::Duration;

use ls_control_plane::config::{ENV_DATABASE_OWNER_URL, ENV_DATABASE_URL, ENV_MIGRATE_ON_START};
use ls_control_plane::db_roles;
use ls_control_plane::migrate::{AppPasswordError, run_and_harden};
use secrecy::SecretString;

use crate::self_hosted::Lookup;

/// The password's variable: made in the data directory ([`crate::keys`]), or set by hand.
pub const ENV_APP_DB_PASSWORD: &str = "LOCKSMITH_APP_DB_PASSWORD";

/// The database could not be prepared; the reason is already on stderr.
#[derive(Debug)]
pub struct CannotStart;

/// `owner` with its user and password replaced by `role` and `password`.
pub fn role_url(owner: &str, role: &str, password: &str) -> Option<String> {
    let (scheme, rest) = owner.split_once("://")?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    (!host.is_empty()).then(|| format!("{scheme}://{role}:{password}@{host}{tail}"))
}

fn app_url(owner: &str, password: &str) -> Option<String> {
    role_url(owner, db_roles::APP, password)
}

/// Stop when a role still logs in with its public password, naming each and what fixes it.
fn refuse_public(still_public: &[&str]) -> Result<(), CannotStart> {
    if still_public.is_empty() {
        return Ok(());
    }
    for role in still_public {
        eprintln!(
            "cannot start: the database role {role} still logs in with the development password that is public in \
             Locksmith's source; {}",
            db_roles::fix_hint(role)
        );
    }
    Err(CannotStart)
}

/// Migrate and harden through the owner URL, retrying while the database is not reachable.
async fn migrate_and_harden(
    owner: &str,
    app_password: Option<&SecretString>,
) -> Result<(), CannotStart> {
    let Ok(options) = ls_control_plane::db::connect_options(&SecretString::from(owner.to_owned()))
    else {
        eprintln!("environment variable {ENV_DATABASE_OWNER_URL} has an invalid value");
        return Err(CannotStart);
    };
    let mut delay = Duration::from_secs(1);
    loop {
        match run_and_harden(options.clone(), app_password).await {
            Ok(still_public) => return refuse_public(&still_public),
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
}

/// `DATABASE_URL` alone: check, through it, that no role logs in with its public password.
async fn check_only(url: &str) -> Result<(), CannotStart> {
    let Ok(options) = ls_control_plane::db::connect_options(&SecretString::from(url.to_owned()))
    else {
        eprintln!("environment variable {ENV_DATABASE_URL} has an invalid value");
        return Err(CannotStart);
    };
    let mut delay = Duration::from_secs(1);
    loop {
        let checked = async {
            let pool = db_roles::admin_pool(&options).await?;
            let found = db_roles::public_logins(&pool, &options).await;
            pool.close().await;
            found
        }
        .await;
        match checked {
            Ok(found) => return refuse_public(&found),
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
}

/// Prepare the database roles as the module says, then answer `DATABASE_URL` from `lookup`, or built from the owner
/// URL and the app password. Reports on stderr (telemetry is not up yet), never a URL or a password.
pub async fn prepare(lookup: Lookup) -> Result<Lookup, CannotStart> {
    let set = |k: &str| lookup(k).filter(|v| !v.trim().is_empty());
    let owner = set(ENV_DATABASE_OWNER_URL);
    if let Some(url) = set(ENV_DATABASE_URL) {
        // `LOCKSMITH_MIGRATE_ON_START=0`: the operator runs `locksmith migrate` (which closes the same logins) first.
        let migrate = set(ENV_MIGRATE_ON_START).is_none_or(|v| v.trim() != "0");
        match owner.filter(|_| migrate) {
            Some(owner) => migrate_and_harden(&owner, None).await?,
            None => check_only(&url).await?,
        }
        return Ok(lookup);
    }
    let (Some(owner), Some(password)) = (owner, set(ENV_APP_DB_PASSWORD)) else {
        return Ok(lookup);
    };
    let Some(url) = app_url(&owner, &password) else {
        eprintln!("environment variable {ENV_DATABASE_OWNER_URL} has an invalid value");
        return Err(CannotStart);
    };
    migrate_and_harden(&owner, Some(&SecretString::from(password))).await?;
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
    use super::{app_url, role_url};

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
        assert_eq!(
            role_url("postgres://u:p@db:5432/x", "audit_verifier", "q").as_deref(),
            Some("postgres://audit_verifier:q@db:5432/x")
        );
    }
}
