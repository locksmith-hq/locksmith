//! Bindings as the gateway reads them: HTTP, Postgres and MCP.

use super::*;

/// One allowed use of a secret: which upstream origin it may be sent to and how it is injected.
/// `auth` says how the gateway signs in ([`crate::http_auth`], SB-1); a binding without it is
/// today's header template.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    /// The secret part of the credential: the key, the password or the client secret.
    pub secret_id: Uuid,
    /// Exact `scheme://host[:port]` the secret may be sent to; no path, no wildcard.
    pub origin: String,
    /// `header` auth: the header the secret is injected into.
    #[serde(default)]
    pub header: String,
    /// `header` auth: the header value with a `{secret}` placeholder, e.g. `Bearer {secret}`.
    #[serde(default)]
    pub template: String,
    #[serde(default)]
    pub auth: crate::http_auth::AuthType,
    /// The part of `secret_id`'s value to use (`pass` of `user:pass`, or a JSON key).
    #[serde(default)]
    pub field: Option<String>,
    /// `basic`: the username.
    #[serde(default)]
    pub username: Option<crate::http_auth::Slot>,
    /// `query`: the parameter the key goes in.
    #[serde(default)]
    pub param: Option<String>,
    /// `oauth_client`: the client id, the token endpoint and the scope asked for.
    #[serde(default)]
    pub client_id: Option<crate::http_auth::Slot>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    /// Permit this origin to resolve to a private or loopback address (the local mock upstream).
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Pinned on an agent's first relay (GW-2), not saved by a person: it never reaches the
    /// install's internal hosts ([`crate::internal_hosts`]), whatever its host resolves to later.
    /// The control plane sets it on the bindings it serves; the gateway on the pins it makes.
    #[serde(default)]
    pub first_use: bool,
}

impl Binding {
    /// Every secret the binding combines: `secret_id` first, then any slot that names one.
    pub fn secret_ids(&self) -> Vec<Uuid> {
        let mut ids = vec![self.secret_id];
        for s in [&self.username, &self.client_id].into_iter().flatten() {
            if let Some(id) = s.secret_id
                && !ids.contains(&id)
            {
                ids.push(id);
            }
        }
        ids
    }

    /// The fields `auth` needs, and none of the others.
    fn check_auth(&self) -> Result<(), &'static str> {
        use crate::http_auth::{AuthType, valid_field, valid_param, valid_scope, valid_token_url};
        if self.field.as_deref().is_some_and(|f| !valid_field(f)) {
            return Err("field");
        }
        let header_set = !self.header.is_empty() || !self.template.is_empty();
        let (username, param, client) = (
            self.username.is_some(),
            self.param.is_some(),
            self.client_id.is_some() || self.token_url.is_some() || self.scope.is_some(),
        );
        match self.auth {
            AuthType::Header => {
                if username || param || client {
                    return Err("auth");
                }
                if !valid_header_name(&self.header) {
                    return Err("header");
                }
                if self.template.matches("{secret}").count() != 1
                    || self.template.chars().any(|c| c.is_control())
                {
                    return Err("template");
                }
            }
            AuthType::Basic => {
                if header_set || param || client {
                    return Err("auth");
                }
                if !self.username.as_ref().is_some_and(|u| u.valid()) {
                    return Err("username");
                }
            }
            AuthType::Query => {
                if header_set || username || client {
                    return Err("auth");
                }
                if !self.param.as_deref().is_some_and(valid_param) {
                    return Err("param");
                }
            }
            AuthType::OauthClient => {
                if header_set || username || param {
                    return Err("auth");
                }
                if !self.client_id.as_ref().is_some_and(|c| c.valid()) {
                    return Err("client_id");
                }
                let url_ok = self
                    .token_url
                    .as_deref()
                    .is_some_and(|u| valid_token_url(u, self.allow_private_hosts));
                if !url_ok {
                    return Err("token_url");
                }
                if self.scope.as_deref().is_some_and(|s| !valid_scope(s)) {
                    return Err("scope");
                }
            }
        }
        Ok(())
    }
}

/// TLS mode for the upstream Postgres leg of a `[[pg]]` binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PgTls {
    Require,
    VerifyFull,
    Disable,
}

fn default_pg_port() -> u16 {
    5432
}

fn default_pg_tls() -> PgTls {
    PgTls::Require
}

fn default_pg_version() -> u32 {
    1
}

/// One Postgres database an agent may reach through the relay (D3). There is deliberately no
/// password field: the password is the secret `secret_id`, decrypted per session.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgBinding {
    /// The client's `database` startup parameter.
    pub name: String,
    pub secret_id: Uuid,
    /// Secret version decrypted for the session (as `[[git_binding]]`). Default 1.
    #[serde(default = "default_pg_version")]
    pub version: u32,
    pub host: String,
    #[serde(default = "default_pg_port")]
    pub port: u16,
    pub user: String,
    pub database: String,
    #[serde(default = "default_pg_tls")]
    pub tls: PgTls,
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Agents only read: `query_database` refuses to write, and sessions through the listener start read-only. It
    /// guards against a mistake. What agents can really do is what `user` may do.
    #[serde(default)]
    pub read_only: bool,
}

impl PgBinding {
    /// Where the gateway signs in with it, as an address without the password.
    pub fn origin(&self) -> String {
        format!(
            "postgresql://{}@{}:{}/{}",
            self.user, self.host, self.port, self.database
        )
    }
}

fn default_mcp_decision() -> ToolDecision {
    ToolDecision::Hide
}

/// One upstream MCP server the gateway proxies at `/mcp/upstream/{name}` (change m2-mcp-gateway).
/// The credential, when there is one, is the secret `secret_id`, injected per request; it is never
/// published in the inventory.
///
/// Two shapes are accepted:
/// - a config-file upstream (no `server_id`): the credential is required, the agent needs a relay
///   grant on it, and `default` and `tools` decide each tool ([`StaticToolPolicy`]);
/// - an org's MCP server, as the control plane serves it (`server_id` set): the credential is
///   optional (`auth: none` has none), the relay grant is asked only with `require_secret_grant`,
///   and the server's access rules decide each tool (`RulesToolPolicy`); `tools` must be empty.
///
/// [`StaticToolPolicy`]: crate::mcp_upstream::policy::StaticToolPolicy
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUpstream {
    /// `[a-z0-9-]{1,32}`, unique: the path segment and the ledger code.
    pub name: String,
    /// Exact Streamable HTTP endpoint: https, no credentials, query or fragment (http only with
    /// `allow_private_hosts`).
    pub url: String,
    /// The org's MCP server this upstream is (the control plane's id); its rules decide the tools.
    #[serde(default)]
    pub server_id: Option<Uuid>,
    /// Also require an unexpired `relay` grant on `secret_id` (servers moved from old bindings).
    #[serde(default)]
    pub require_secret_grant: bool,
    /// The credential's secret. `secret_id`, `header` and `template` come all together or not at
    /// all.
    #[serde(default)]
    pub secret_id: Option<Uuid>,
    #[serde(default)]
    pub header: Option<String>,
    /// Header value with exactly one `{secret}` placeholder.
    #[serde(default)]
    pub template: Option<String>,
    /// Each user signs in to the server with OAuth: an agent uses its user's account ([`crate::mcp_accounts`]). Only
    /// for an org's server, which then has no secret.
    #[serde(default)]
    pub oauth: bool,
    /// Decision for a tool without a rule in `tools` (config-file upstreams). Default `hide`.
    #[serde(default = "default_mcp_decision")]
    pub default: ToolDecision,
    #[serde(default)]
    pub allow_private_hosts: bool,
    /// Secret version injected (MCP requests carry none). The control plane names the newest; 1 in a bindings file.
    #[serde(default = "default_pg_version")]
    pub version: u32,
    /// Per-tool decisions (config-file upstreams); keys are exact, case-sensitive tool names.
    #[serde(default)]
    pub tools: BTreeMap<String, ToolDecision>,
    /// What the server may ask the agent's user (elicitation) and which skills it may serve.
    #[serde(default)]
    pub user_input: McpUserInput,
}

/// An upstream's user input settings (design smith-mcp-elicitation-and-skills, ES-2): forms on, links off with an
/// empty domain allowlist, dynamic skills off.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpUserInput {
    /// The server may ask the user to fill in a form.
    #[serde(default = "yes")]
    pub forms: bool,
    /// The server may send the user to a web page.
    #[serde(default)]
    pub links: bool,
    /// Hosts a link may point to (exact host, or `*.example.com` for its subdomains). Empty: none.
    #[serde(default)]
    pub link_domains: Vec<String>,
    /// Skills whose files are `dynamic` (no digests to check) are served.
    #[serde(default)]
    pub dynamic_skills: bool,
}

pub(super) fn yes() -> bool {
    true
}

impl Default for McpUserInput {
    fn default() -> Self {
        Self {
            forms: true,
            links: false,
            link_domains: Vec::new(),
            dynamic_skills: false,
        }
    }
}

/// The credential an upstream sends: which secret, and how it is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpCredential<'a> {
    pub secret_id: Uuid,
    pub version: u32,
    pub header: &'a str,
    pub template: &'a str,
}

/// Who passes the `/mcp/upstream/{name}` gate before any tool is decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpGate {
    /// An agent with an unexpired `relay` grant on this secret.
    Grant(Uuid),
    /// Every agent of the org: the server's rules decide.
    Rules,
    /// Nobody (a server that asks for a grant but has no secret to grant).
    Closed,
}

impl McpUpstream {
    /// The credential, when the upstream has one.
    pub fn credential(&self) -> Option<McpCredential<'_>> {
        match (self.secret_id, &self.header, &self.template) {
            (Some(secret_id), Some(header), Some(template)) => Some(McpCredential {
                secret_id,
                version: self.version,
                header,
                template,
            }),
            _ => None,
        }
    }

    /// The gate in front of this upstream.
    pub fn gate(&self) -> McpGate {
        match (self.server_id, self.secret_id) {
            // A config-file upstream always has a secret (validated).
            (None, Some(secret)) => McpGate::Grant(secret),
            (None, None) => McpGate::Closed,
            (Some(_), secret) if self.require_secret_grant => {
                secret.map_or(McpGate::Closed, McpGate::Grant)
            }
            (Some(_), _) => McpGate::Rules,
        }
    }
}

fn valid_mcp_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl McpUpstream {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if !valid_mcp_name(&self.name) {
            return Err("name");
        }
        let url = Url::parse(&self.url).map_err(|_| "url")?;
        let scheme_ok =
            url.scheme() == "https" || (url.scheme() == "http" && self.allow_private_hosts);
        if !scheme_ok
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("url");
        }
        match (&self.secret_id, &self.header, &self.template) {
            (Some(_), Some(header), Some(template)) => {
                if !valid_header_name(header) {
                    return Err("header");
                }
                if template.matches("{secret}").count() != 1
                    || template.chars().any(|c| c.is_control())
                {
                    return Err("template");
                }
            }
            // No credential: only an org's server (its rules gate it), never a config file.
            (None, None, None) if self.server_id.is_some() => {}
            (None, _, _) => return Err("secret_id"),
            (_, None, _) => return Err("header"),
            (_, _, None) => return Err("template"),
        }
        if self.oauth && (self.server_id.is_none() || self.secret_id.is_some()) {
            return Err("oauth");
        }
        if self.version == 0 {
            return Err("version");
        }
        if !self.tools.keys().all(|k| valid_tool_name(k)) {
            return Err("tools");
        }
        // An org's server is decided by its rules alone.
        if self.server_id.is_some() && !self.tools.is_empty() {
            return Err("tools");
        }
        if self.user_input.link_domains.len() > 50
            || !self
                .user_input
                .link_domains
                .iter()
                .all(|d| crate::mcp_upstream::elicit::valid_domain_pattern(d))
        {
            return Err("user_input");
        }
        Ok(())
    }
}

/// The bindings file: the org the gateway acts for, and its bindings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub org_id: Uuid,
    #[serde(default, rename = "binding")]
    pub bindings: Vec<Binding>,
    /// AWS credential-vending bindings (D2); none by default.
    #[serde(default, rename = "aws_binding")]
    pub aws_bindings: Vec<crate::aws_policy::AwsBinding>,
    /// Google Cloud access for agents, with no stored key; none by default.
    #[serde(default, rename = "gcp_binding")]
    pub gcp_bindings: Vec<crate::gcp_calls::GcpBinding>,
    /// SSH servers agents log in to with a key they never hold; none by default.
    #[serde(default, rename = "ssh_binding")]
    pub ssh_bindings: Vec<crate::ssh_sign::SshBinding>,
    #[serde(default, rename = "pg")]
    pub pg: Vec<PgBinding>,
    /// Git repositories a secret may be used for through `/git/...` (D1).
    #[serde(default, rename = "git_binding")]
    pub git_bindings: Vec<crate::git::GitBinding>,
    /// Upstream MCP servers proxied at `/mcp/upstream/{name}`; none by default.
    #[serde(default, rename = "mcp_upstream")]
    pub mcp_upstreams: Vec<McpUpstream>,
}

impl Bindings {
    /// No org (the nil id) and no bindings: the shared gateway's closed app, which refuses
    /// every request.
    pub fn none() -> Self {
        Self {
            org_id: Uuid::nil(),
            bindings: Vec::new(),
            aws_bindings: Vec::new(),
            gcp_bindings: Vec::new(),
            ssh_bindings: Vec::new(),
            pg: Vec::new(),
            git_bindings: Vec::new(),
            mcp_upstreams: Vec::new(),
        }
    }

    /// Parse and validate a bindings TOML document.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let parsed: Bindings = toml::from_str(text).map_err(|_| ConfigError::BindingsUnreadable)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Parse and validate the same document as JSON: an org's bindings as the control plane
    /// serves them to a [`OrgMode::Token`] gateway. Every `allow_private_hosts` is forced off,
    /// so a binding in the shared gateway never reaches a loopback, private or link-local
    /// address, whatever its row says.
    pub fn from_control_plane(body: &[u8]) -> Result<Self, ConfigError> {
        let mut parsed: Bindings =
            serde_json::from_slice(body).map_err(|_| ConfigError::BindingsUnreadable)?;
        parsed.forbid_private_hosts();
        parsed.validate()?;
        Ok(parsed)
    }

    /// Turn off every `allow_private_hosts` (and Git's `plain_http`).
    pub fn forbid_private_hosts(&mut self) {
        for b in &mut self.bindings {
            b.allow_private_hosts = false;
        }
        for b in &mut self.pg {
            b.allow_private_hosts = false;
        }
        for b in &mut self.git_bindings {
            b.allow_private_hosts = false;
            // Plain HTTP is for a local Git server; the shared gateway speaks HTTPS only.
            b.plain_http = false;
        }
        for b in &mut self.mcp_upstreams {
            b.allow_private_hosts = false;
        }
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let mut seen = HashSet::new();
        let mut git_seen = HashSet::new();
        let mut aws_seen = HashSet::new();
        for (index, a) in self.aws_bindings.iter().enumerate() {
            a.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !aws_seen.insert(a.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "aws_binding.secret_id",
                });
            }
        }
        let mut gcp_seen = HashSet::new();
        for (index, g) in self.gcp_bindings.iter().enumerate() {
            g.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !gcp_seen.insert(g.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "gcp_binding.secret_id",
                });
            }
        }
        let mut ssh_seen = HashSet::new();
        for (index, s) in self.ssh_bindings.iter().enumerate() {
            s.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !ssh_seen.insert(s.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "ssh_binding.secret_id",
                });
            }
        }
        for (index, g) in self.git_bindings.iter().enumerate() {
            g.validate()
                .map_err(|field| ConfigError::Binding { index, field })?;
            if !git_seen.insert(g.secret_id) {
                return Err(ConfigError::Binding {
                    index,
                    field: "git_binding.secret_id",
                });
            }
        }
        for (index, b) in self.bindings.iter().enumerate() {
            let bad = |field| ConfigError::Binding { index, field };
            if !seen.insert(b.secret_id) {
                return Err(bad("secret_id"));
            }
            let url = Url::parse(&b.origin).map_err(|_| bad("origin"))?;
            let origin_only = matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none();
            if !origin_only {
                return Err(bad("origin"));
            }
            b.check_auth().map_err(bad)?;
        }
        let mut mcp_names = HashSet::new();
        let mut mcp_secrets = HashSet::new();
        for (index, m) in self.mcp_upstreams.iter().enumerate() {
            let bad = |field| ConfigError::McpUpstream { index, field };
            m.validate().map_err(bad)?;
            if !mcp_names.insert(m.name.as_str()) {
                return Err(bad("name"));
            }
            if let Some(secret) = m.secret_id
                && !mcp_secrets.insert(secret)
            {
                return Err(bad("secret_id"));
            }
        }
        let mut names = HashSet::new();
        let mut pg_secrets = HashSet::new();
        for (index, b) in self.pg.iter().enumerate() {
            let bad = |field| ConfigError::PgBinding { index, field };
            if b.name.is_empty() || !names.insert(b.name.as_str()) {
                return Err(bad("name"));
            }
            if !pg_secrets.insert(b.secret_id) {
                return Err(bad("secret_id"));
            }
            if b.version == 0 {
                return Err(bad("version"));
            }
            if b.host.is_empty()
                || b.host
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '/')
            {
                return Err(bad("host"));
            }
            if b.user.is_empty() || b.database.is_empty() {
                return Err(bad("user"));
            }
            if b.tls == PgTls::Disable && !b.allow_private_hosts {
                return Err(bad("tls"));
            }
        }
        Ok(())
    }

    /// The AWS binding for `secret_id`, if any.
    pub fn aws_for_secret(&self, secret_id: Uuid) -> Option<&crate::aws_policy::AwsBinding> {
        self.aws_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Google Cloud binding for `secret_id`, if any.
    pub fn gcp_for_secret(&self, secret_id: Uuid) -> Option<&crate::gcp_calls::GcpBinding> {
        self.gcp_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The SSH server `secret_id` is the key of, if any.
    pub fn ssh_for_secret(&self, secret_id: Uuid) -> Option<&crate::ssh_sign::SshBinding> {
        self.ssh_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Postgres binding named `name`, if any.
    pub fn pg_by_name(&self, name: &str) -> Option<&PgBinding> {
        self.pg.iter().find(|b| b.name == name)
    }

    /// The Postgres binding whose login is `secret_id`, if any.
    pub fn pg_for_secret(&self, secret_id: Uuid) -> Option<&PgBinding> {
        self.pg.iter().find(|b| b.secret_id == secret_id)
    }

    /// The Git binding for `secret_id`, if any.
    pub fn git_for_secret(&self, secret_id: Uuid) -> Option<&crate::git::GitBinding> {
        self.git_bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// Whether `secret_id` has a binding of any kind (relay, Git, AWS, Google Cloud, SSH, Postgres or MCP), or is
    /// one part of a relay binding's credential (a username or client id secret).
    pub fn binds(&self, secret_id: Uuid) -> bool {
        self.bindings
            .iter()
            .any(|b| b.secret_ids().contains(&secret_id))
            || self.git_for_secret(secret_id).is_some()
            || self.aws_for_secret(secret_id).is_some()
            || self.gcp_for_secret(secret_id).is_some()
            || self.ssh_for_secret(secret_id).is_some()
            || self.pg.iter().any(|b| b.secret_id == secret_id)
            || self
                .mcp_upstreams
                .iter()
                .any(|m| m.secret_id == Some(secret_id))
    }

    /// The binding for `secret_id`, if any.
    pub fn for_secret(&self, secret_id: Uuid) -> Option<&Binding> {
        self.bindings.iter().find(|b| b.secret_id == secret_id)
    }

    /// The relay binding an agent reaches by naming `secret_id`: the one whose secret it is, else
    /// the only one that uses it for another part (`JIRA_USER` of a Basic binding). A secret that
    /// is a part of several bindings reaches none: the agent names the key instead.
    pub fn relay_for(&self, secret_id: Uuid) -> Option<&Binding> {
        if let Some(b) = self.for_secret(secret_id) {
            return Some(b);
        }
        let mut parts = self
            .bindings
            .iter()
            .filter(|b| b.secret_ids().contains(&secret_id));
        match (parts.next(), parts.next()) {
            (Some(b), None) => Some(b),
            _ => None,
        }
    }
}
