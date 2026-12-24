//! Locksmith's own apps at vendors whose MCP servers register no client by themselves.
//!
//! Users then sign in with one press, as they do where Locksmith registers itself ([`crate::mcp_oauth`]): nobody types
//! a client id. The apps are this gateway's settings, `LOCKSMITH_MCP_OAUTH_<VENDOR>_CLIENT_ID` and `_CLIENT_SECRET`;
//! in the cloud the owner registers one per vendor, a self-hosted install its own. An admin may still use another app
//! for a server (`source: manual`).
//!
//! A GitHub App (`_APP_SLUG` set) reaches only the repositories of the accounts it is installed on, so its users are
//! also given the address where they choose them (`install_url`).
//!
//! An app's sign-in is good for everything the user has at the vendor, and vendors such as GitHub do not bind a token
//! to one MCP server. So an app serves only the vendor's own MCP server, by its origin: any other server can name the
//! same authorization server in its metadata, and would be handed the token. The app's secret goes only to the
//! vendor's own token endpoint, whatever the stored client says.

use secrecy::SecretString;
use url::Url;

use crate::mcp_oauth::{Client, Found, Registered, Source, TokenAuth};
use crate::oauth_broker::App;

/// A vendor Locksmith may have an app at.
struct Vendor {
    /// The `<VENDOR>` of the settings.
    env: &'static str,
    /// The origin of its MCP server.
    server: &'static str,
    issuer: &'static str,
    token_auth: TokenAuth,
    /// Where users choose what an app may reach: around the app's slug.
    install: (&'static str, &'static str),
}

const VENDORS: &[Vendor] = &[
    // https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app
    Vendor {
        env: "GITHUB",
        server: "https://api.githubcopilot.com",
        issuer: "https://github.com/login/oauth",
        token_auth: TokenAuth::Post,
        install: ("https://github.com/apps/", "/installations/new"),
    },
];

/// How a client signs in at a vendor known here.
pub fn token_auth(issuer: &str) -> Option<TokenAuth> {
    VENDORS
        .iter()
        .find(|v| v.issuer == issuer)
        .map(|v| v.token_auth)
}

/// One app. No `Debug`/`Clone`: it holds the client secret.
pub struct McpApp {
    /// The MCP server's origin.
    server: String,
    issuer: String,
    token_auth: TokenAuth,
    install_url: Option<String>,
    app: App,
}

/// The install's apps. No `Debug`.
#[derive(Default)]
pub struct McpApps(Vec<McpApp>);

fn origin(url: &str) -> Option<url::Origin> {
    Url::parse(url)
        .ok()
        .map(|u| u.origin())
        .filter(url::Origin::is_tuple)
}

fn same_origin(a: &str, b: &str) -> bool {
    origin(a).is_some_and(|a| Some(a) == origin(b))
}

impl McpApps {
    /// The apps set in the environment. `Err` names the setting that is missing or wrong.
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let mut apps = Vec::new();
        for v in VENDORS {
            let name = |part: &str| format!("LOCKSMITH_MCP_OAUTH_{}_{part}", v.env);
            let read = |k: &str| {
                get(k)
                    .map(|v| v.trim().to_owned())
                    .filter(|v| !v.is_empty())
            };
            let (id_var, secret_var) = (name("CLIENT_ID"), name("CLIENT_SECRET"));
            let slug_var = name("APP_SLUG");
            let slug = read(&slug_var);
            if slug
                .as_ref()
                .is_some_and(|s| !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            {
                return Err(slug_var);
            }
            match (read(&id_var), read(&secret_var)) {
                (None, None) if slug.is_none() => {}
                (Some(client_id), Some(secret)) => apps.push(McpApp {
                    server: v.server.to_owned(),
                    issuer: v.issuer.to_owned(),
                    token_auth: v.token_auth,
                    install_url: slug.map(|s| format!("{}{s}{}", v.install.0, v.install.1)),
                    app: App {
                        client_id,
                        client_secret: SecretString::from(secret),
                    },
                }),
                (None, _) => return Err(id_var),
                (Some(_), None) => return Err(secret_var),
            }
        }
        Ok(Self(apps))
    }

    /// An app given directly (tests).
    pub fn with(mut self, server: &str, issuer: &str, app: App) -> Self {
        self.0.push(McpApp {
            server: server.to_owned(),
            issuer: issuer.to_owned(),
            token_auth: TokenAuth::Post,
            install_url: Some(format!("{issuer}/install")),
            app,
        });
        self
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Locksmith's app for a first sign-in at `server`, whose authorization server is `found`.
    pub fn registered(&self, server: &str, found: &Found) -> Option<(Registered, Option<&str>)> {
        self.0
            .iter()
            .find(|a| {
                same_origin(&a.server, server)
                    && a.issuer == found.issuer
                    && same_origin(&a.issuer, &found.token_endpoint)
            })
            .map(|a| {
                let app = Registered {
                    source: Source::InstallApp,
                    client_id: a.app.client_id.clone(),
                    token_auth: a.token_auth,
                    secret: None,
                    secret_expires_at: None,
                };
                (app, a.install_url.as_deref())
            })
    }

    /// The secret of a stored client that is one of these apps; `None` when the install no longer has that app.
    pub fn secret(&self, client: &Client) -> Option<&SecretString> {
        self.0
            .iter()
            .find(|a| {
                client.install_app
                    && a.app.client_id == client.client_id
                    && a.issuer == client.issuer
                    && same_origin(&a.server, &client.resource)
                    && same_origin(&a.issuer, &client.token_endpoint)
            })
            .map(|a| &a.app.client_secret)
    }
}

#[cfg(test)]
#[path = "mcp_apps_tests.rs"]
mod tests;
