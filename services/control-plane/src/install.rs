//! Self-hosted installs with one workspace (self-host-docker.md S5, decisions SH-4 and SH-5).
//!
//! With `LOCKSMITH_INSTALL=single` (the default of `locksmith serve`):
//! * Nobody can sign up until the install has an owner. While no user exists, the API prints a one-time setup link
//!   in its logs (`<console>/#/setup/<token>`); whoever opens it and signs in becomes the owner of the install's one
//!   workspace (`POST /v1/setup`). The token lives only in this process, as its SHA-256: a restart before anyone
//!   used it prints a new one, and once used it is gone.
//! * After that, sign-up is invite-only: a new identity gets in only with an open invite for its verified email in
//!   the workspace, which its first sign-in accepts ([`crate::users::resolve_with`]). A paid sign-in policy also lets
//!   in someone it adds itself through the workspace's single sign-on connection (just-in-time, or a person the
//!   company's directory created: [`crate::sign_in_policy::SignInPolicy::admits`]). Anyone else is refused with
//!   `not-invited` before any row is written.
//! * No other org can be created (`POST /v1/orgs` answers `409`). A user gets no workspace of their own (decision
//!   WA-2), and no request can act in any other org there: every
//!   request is bound to the workspace and needs a membership there ([`crate::auth::OrgBinding`]), the gateway serves
//!   only the workspace, and only an invite to the workspace admits anyone. The console shows only the workspace.
//! * The workspace is the one marked `orgs.is_install_workspace` (migration 0125; `POST /v1/setup` marks it). It
//!   cannot be deleted (`DELETE /v1/orgs/{id}` answers `409`): with no workspace the install would refuse every
//!   request.

use std::sync::Mutex;
use std::time::Duration;

use subtle::ConstantTimeEq;

use crate::config::ConfigError;
use crate::db::{Database, DbReadiness, sql};
use crate::invite_token::{InviteToken, PresentedInvite, TokenHash};
use crate::problem::ApiError;

/// `single` for a self-hosted install with one workspace; unset or `shared` for the hosted service.
pub const ENV_INSTALL: &str = "LOCKSMITH_INSTALL";
/// The name the workspace gets when the owner claims the install (they can rename it later).
pub const ENV_WORKSPACE_NAME: &str = "LOCKSMITH_WORKSPACE_NAME";
const DEFAULT_WORKSPACE_NAME: &str = "Locksmith";

/// How this API admits people.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Install {
    /// The hosted service: a sign-up gets a first workspace (unless it came by invite or single sign-on) and may
    /// create more.
    Shared,
    /// One workspace, set up through the setup link, invite-only after that.
    Single { workspace_name: String },
}

impl Install {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let mode = get(ENV_INSTALL).map(|v| v.trim().to_ascii_lowercase());
        match mode.as_deref() {
            None | Some("" | "shared") => Ok(Self::Shared),
            Some("single") => {
                let workspace_name = get(ENV_WORKSPACE_NAME)
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| DEFAULT_WORKSPACE_NAME.to_owned());
                if workspace_name.chars().count() > 100 {
                    return Err(ConfigError::Invalid(ENV_WORKSPACE_NAME));
                }
                Ok(Self::Single { workspace_name })
            }
            Some(_) => Err(ConfigError::Invalid(ENV_INSTALL)),
        }
    }
}

/// The single-workspace state the API keeps: the workspace's name for the setup, and the setup link's token.
pub struct SingleWorkspace {
    pub workspace_name: String,
    setup: Mutex<Option<TokenHash>>,
}

impl SingleWorkspace {
    pub fn new(workspace_name: String) -> Self {
        Self {
            workspace_name,
            setup: Mutex::new(None),
        }
    }

    /// Make the setup token. Only its hash is kept; the token itself is returned to be printed once.
    pub fn open_setup(&self) -> Option<InviteToken> {
        let (token, hash) = InviteToken::mint()?;
        *self.setup.lock().unwrap_or_else(|p| p.into_inner()) = Some(hash);
        Some(token)
    }

    /// Spend the setup token when `presented` is it: true at most once per token. A failed setup gives it back
    /// with [`Self::restore`].
    pub fn take_setup(&self, presented: &PresentedInvite) -> Option<TokenHash> {
        let hash = presented.hash()?;
        let mut held = self.setup.lock().unwrap_or_else(|p| p.into_inner());
        let matches = held.is_some_and(|h| bool::from(h.ct_eq(&hash)));
        matches.then(|| held.take()).flatten()
    }

    /// Put a spent token back after the setup it was spent on failed.
    pub fn restore(&self, hash: TokenHash) {
        let mut held = self.setup.lock().unwrap_or_else(|p| p.into_inner());
        if held.is_none() {
            *held = Some(hash);
        }
    }
}

/// Whether anyone has signed in to this install yet.
pub async fn has_users(db: &Database) -> Result<bool, ApiError> {
    db.without_org(|c| {
        Box::pin(async move {
            Ok(sql::query_scalar("SELECT install_has_users()")
                .fetch_one(c)
                .await?)
        })
    })
    .await
}

/// The install's workspace (migration 0058), once the owner has set it up.
pub async fn workspace(db: &Database) -> Result<Option<uuid::Uuid>, ApiError> {
    db.without_org(|c| Box::pin(async move { Ok(workspace_in(c).await?) }))
        .await
}

/// [`workspace`], in a transaction that is already open.
pub async fn workspace_in(c: &mut sql::PgConnection) -> sql::Result<Option<uuid::Uuid>> {
    sql::query_scalar("SELECT install_workspace()")
        .fetch_one(c)
        .await
}

/// Once the migrations are applied, print the setup link if nobody has signed in yet. Retries while the
/// database is unreachable; returns after printing it or finding users.
pub async fn announce_setup(
    db: Database,
    readiness: std::sync::Arc<DbReadiness>,
    single: std::sync::Arc<SingleWorkspace>,
    console_url: String,
) {
    loop {
        if readiness.is_migrated() {
            match has_users(&db).await {
                Ok(true) => return,
                Ok(false) => {
                    let Some(token) = single.open_setup() else {
                        tracing::error!("could not make the setup link: the random source failed");
                        return;
                    };
                    let link = format!("{console_url}/#/setup/{}", token.link_text());
                    tracing::warn!(
                        "nobody has signed in yet. To become the owner of this Locksmith, open {link} and sign in. \
                         The link works once; restarting makes a new one."
                    );
                    return;
                }
                Err(_) => {}
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    }

    #[test]
    fn install_defaults_to_shared_and_single_names_its_workspace() {
        assert_eq!(Install::from_lookup(lookup(&[])), Ok(Install::Shared));
        assert_eq!(
            Install::from_lookup(lookup(&[(ENV_INSTALL, "single")])),
            Ok(Install::Single {
                workspace_name: "Locksmith".into()
            })
        );
        assert_eq!(
            Install::from_lookup(lookup(&[
                (ENV_INSTALL, "single"),
                (ENV_WORKSPACE_NAME, " Acme ")
            ])),
            Ok(Install::Single {
                workspace_name: "Acme".into()
            })
        );
        assert_eq!(
            Install::from_lookup(lookup(&[(ENV_INSTALL, "many")])),
            Err(ConfigError::Invalid(ENV_INSTALL))
        );
    }

    fn presented(token: &str) -> PresentedInvite {
        serde_json::from_value(serde_json::Value::String(token.to_owned())).unwrap()
    }

    #[test]
    fn the_setup_token_works_once_and_only_as_printed() {
        let single = SingleWorkspace::new("Locksmith".into());
        let token = single.open_setup().unwrap();
        let text = token.link_text().to_owned();
        assert!(
            single
                .take_setup(&presented("x".repeat(43).as_str()))
                .is_none()
        );
        let spent = single.take_setup(&presented(&text)).expect("first use");
        assert!(single.take_setup(&presented(&text)).is_none(), "second use");
        single.restore(spent);
        assert!(
            single.take_setup(&presented(&text)).is_some(),
            "after restore"
        );
    }
}
